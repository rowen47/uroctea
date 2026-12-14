#include "input.hpp"

#include <arpa/inet.h>
#include <algorithm>
#include <cerrno>
#include <charconv>
#include <fcntl.h>
#include <set>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace netproof {
namespace input {

void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

std::string terminal_text(std::string_view text) {
    constexpr char hex[] = "0123456789abcdef";
    std::string clean;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const auto byte = static_cast<unsigned char>(text[i]);
        unsigned control = byte;
        if (byte == 0xc2 && i + 1 < text.size()) {
            const auto next = static_cast<unsigned char>(text[i + 1]);
            if (next >= 0x80 && next <= 0x9f) {
                control = next;
                ++i;
            }
        }
        if (control < 0x20 || (control >= 0x7f && control <= 0x9f &&
                              (control == 0x7f || byte == 0xc2))) {
            clean += "\\x";
            clean += hex[control >> 4];
            clean += hex[control & 15];
        } else clean += text[i];
    }
    return clean;
}

std::string read(const std::filesystem::path& path) {
    struct InputFile {
        int fd;
        ~InputFile() { if (fd >= 0) ::close(fd); }
    };
    require(path.native().find('\0') == std::string::npos, "input path contains a NUL character");
    const InputFile file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY)};
    require(file.fd >= 0, "cannot open " + path.string());
    struct stat info{};
    require(::fstat(file.fd, &info) == 0 && S_ISREG(info.st_mode), "input must be a regular file: " + path.string());
    constexpr std::size_t max_size = 8 * 1024 * 1024;
    require(info.st_size >= 0 && static_cast<std::uintmax_t>(info.st_size) <= max_size,
            "input exceeds 8 MiB: " + path.string());
    std::string contents;
    std::array<char, 16384> buffer;
    while (true) {
        const auto count = ::read(file.fd, buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) continue;
        require(count >= 0, "could not read: " + path.string());
        if (count == 0) break;
        const auto bytes = static_cast<std::size_t>(count);
        require(bytes <= max_size - contents.size(), "input exceeds 8 MiB: " + path.string());
        contents.append(buffer.data(), bytes);
    }
    return contents;
}

Json json(const std::filesystem::path& path) {
    try {
        std::vector<std::set<std::string>> objects;
        return Json::parse(read(path), [&](int depth, Json::parse_event_t event, Json& value) {
            require(depth <= 64, "JSON nesting exceeds 64");
            if (event == Json::parse_event_t::object_start) objects.emplace_back();
            if (event == Json::parse_event_t::object_end) objects.pop_back();
            if (event == Json::parse_event_t::key)
                require(objects.back().insert(value.get<std::string>()).second,
                        "duplicate JSON key: " + value.get<std::string>());
            return true;
        });
    } catch (const std::exception& error) {
        throw std::runtime_error(path.string() + ": " + error.what());
    }
}

void keys(const Json& object, std::initializer_list<std::string_view> allowed) {
    require(object.is_object(), "expected JSON object");
    for (auto it = object.begin(); it != object.end(); ++it)
        require(std::find(allowed.begin(), allowed.end(), it.key()) != allowed.end(),
                "unexpected field: " + it.key());
}

unsigned number(std::string_view text, unsigned maximum) {
    unsigned result = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), result);
    require(error == std::errc{} && end == text.data() + text.size() && result <= maximum,
            "invalid number: " + std::string(text));
    return result;
}

unsigned number(const Json& value, unsigned maximum) {
    require(value.is_number_integer(), "expected unsigned integer");
    auto result = value.get<std::uint64_t>();
    require(result <= maximum, "integer out of range");
    return static_cast<unsigned>(result);
}

Protocol protocol(const std::string& value) {
    if (value == "tcp") return 6;
    if (value == "udp") return 17;
    if (value == "icmp") return 1;
    return static_cast<Protocol>(number(std::string_view(value), 255));
}

Interval ports(const std::string& value) {
    auto colon = value.find(':');
    auto first = number(std::string_view(value).substr(0, colon), 65535);
    auto last = colon == std::string::npos ? first :
        number(std::string_view(value).substr(colon + 1), 65535);
    require(first <= last, "reversed port interval: " + value);
    return {first, last};
}

} // namespace input

IPv4 parse_ipv4(const std::string& text) {
    in_addr address{};
    input::require(text.find('\0') == std::string::npos &&
                   inet_pton(AF_INET, text.c_str(), &address) == 1, "invalid IPv4 address: " + text);
    return ntohl(address.s_addr);
}

std::string format_ipv4(IPv4 address) {
    return std::to_string(address >> 24) + "." + std::to_string((address >> 16) & 255) +
        "." + std::to_string((address >> 8) & 255) + "." + std::to_string(address & 255);
}

Interval Prefix::range() const {
    input::require(length <= 32, "IPv4 prefix length exceeds 32");
    const auto host = static_cast<IPv4>((std::uint64_t{1} << (32 - length)) - 1);
    return {address & ~host, address | host};
}

Prefix parse_prefix(const std::string& text) {
    auto slash = text.find('/');
    return {parse_ipv4(text.substr(0, slash)), slash == std::string::npos ? 32 :
        input::number(std::string_view(text).substr(slash + 1), 32)};
}

namespace {

using input::keys;
using input::require;

Location location(const Json& value) {
    keys(value, {"node", "interface"});
    Location result{value.at("node"), value.at("interface")};
    require(!result.node.empty() && !result.interface.empty(), "empty location name");
    return result;
}

const Json& array(const Json& value) {
    require(value.is_array(), "expected JSON array");
    return value;
}

Protocol protocol_value(const Json& value) {
    if (value.is_string()) return input::protocol(value.get<std::string>());
    return static_cast<Protocol>(input::number(value, 255));
}

Profile profile_value(const Json& value) {
    const std::string name = value.value("profile", "unspecified");
    if (name == "unspecified") return Profile::unspecified;
    if (name == "tcp_syn") return Profile::tcp_syn;
    if (name == "udp_first") return Profile::udp_first;
    throw std::runtime_error("invalid packet profile: " + name);
}

Packet packet_value(const Json& packet) {
    keys(packet, {"src", "dst", "sport", "dport", "protocol"});
    return {parse_ipv4(packet.at("src")), parse_ipv4(packet.at("dst")),
        static_cast<Port>(input::number(packet.value("sport", Json(0)), 65535)),
        static_cast<Port>(input::number(packet.value("dport", Json(0)), 65535)),
        protocol_value(packet.at("protocol"))};
}

std::vector<Test> selector(const Json& value) {
    keys(value, {"src", "dst", "sport", "dport", "protocol"});
    std::vector<Test> result;
    if (value.contains("src")) result.push_back({Field::source, parse_prefix(value.at("src")).range()});
    if (value.contains("dst")) result.push_back({Field::destination, parse_prefix(value.at("dst")).range()});
    if (value.contains("protocol")) {
        auto protocol = protocol_value(value.at("protocol"));
        result.push_back({Field::protocol, {protocol, protocol}});
    }
    for (const auto& [key, field] : {std::pair{"sport", Field::source_port},
                                    std::pair{"dport", Field::destination_port}}) {
        if (!value.contains(key)) continue;
        const auto& port = value.at(key);
        if (port.is_string()) {
            result.push_back({field, input::ports(port.get<std::string>())});
        } else {
            auto number = input::number(port, 65535);
            result.push_back({field, {number, number}});
        }
    }
    return result;
}

} // namespace

Model load_model(const std::filesystem::path& path) {
    const auto config = input::json(path);
    keys(config, {"nodes"});
    Model model;
    for (const auto& entry : array(config.at("nodes"))) {
        keys(entry, {"id", "forwarding", "interfaces", "routes", "iptables", "nftables"});
        const std::string id = entry.at("id");
        require(!id.empty() && !model.nodes.contains(id), "empty or duplicate node: " + id);
        Node& node = model.nodes[id];
        node.forwarding = entry.value("forwarding", false);
        for (const auto& item : array(entry.at("interfaces"))) {
            keys(item, {"id", "addresses", "peer"});
            const std::string name = item.at("id");
            require(!name.empty() && !node.interfaces.contains(name), "empty or duplicate interface: " + name);
            auto& iface = node.interfaces[name];
            const auto addresses = item.value("addresses", Json::array());
            for (const auto& address : array(addresses))
                iface.addresses.push_back(parse_prefix(address));
            if (item.contains("peer")) iface.peer = location(item.at("peer"));
        }
        std::set<std::pair<IPv4, unsigned>> prefixes;
        std::size_t index = 0;
        const auto routes = entry.value("routes", Json::array());
        for (const auto& item : array(routes)) {
            keys(item, {"prefix", "out"});
            auto prefix = parse_prefix(item.at("prefix"));
            auto out = item.at("out").get<std::string>();
            require(node.interfaces.contains(out), "route uses missing interface: " + id + "/" + out);
            require(prefixes.emplace(prefix.range().first, prefix.length).second,
                    "equal destination prefixes require an unambiguous supplied FIB at " + id);
            node.routes.push_back({prefix, out, {path.string(),
                id + "/routes/" + std::to_string(index++), item.dump(), 0}});
        }
        std::stable_sort(node.routes.begin(), node.routes.end(), [](const auto& left, const auto& right) {
            return left.prefix.length > right.prefix.length;
        });
        require(!entry.contains("iptables") || !entry.contains("nftables"),
                "mixed iptables and native nftables input is outside the model at " + id);
        if (entry.contains("iptables")) {
            const std::string file = entry.at("iptables");
            require(!file.empty(), "empty iptables path at " + id);
            import_iptables(node, path.parent_path() / file);
        }
        if (entry.contains("nftables")) {
            const std::string file = entry.at("nftables");
            require(!file.empty(), "empty nftables path at " + id);
            import_nftables(node, path.parent_path() / file);
        }
    }
    require(!model.nodes.empty(), "model has no nodes");
    for (const auto& [id, node] : model.nodes) {
        for (const auto& [name, iface] : node.interfaces) {
            if (!iface.peer) continue;
            const auto& peer = *iface.peer;
            require(model.nodes.contains(peer.node) &&
                    model.nodes.at(peer.node).interfaces.contains(peer.interface),
                    "missing peer for " + id + "/" + name);
            const auto& reverse = model.nodes.at(peer.node).interfaces.at(peer.interface).peer;
            require(reverse == Location{id, name} && peer != Location{id, name},
                    "link must join two distinct reciprocal interfaces: " + id + "/" + name);
        }
    }
    return model;
}

Query load_query(const std::filesystem::path& path) {
    const auto value = input::json(path);
    keys(value, {"start", "original", "target", "delivered_header", "expect", "profile"});
    Query result;
    result.start = location(value.at("start"));
    result.profile = profile_value(value);
    if (value.contains("target")) {
        result.target = value.at("target").get<std::string>();
        require(!result.target->empty(), "empty target");
    }
    result.original = selector(value.value("original", Json::object()));
    result.delivered_header = selector(value.value("delivered_header", Json::object()));
    const std::string expect = value.value("expect", "isolated");
    if (expect == "isolated") result.expect = Expectation::isolated;
    else if (expect == "reachable") result.expect = Expectation::reachable;
    else if (expect == "always_delivered") result.expect = Expectation::always_delivered;
    else throw std::runtime_error("invalid expectation: " + expect);
    return result;
}

TraceRequest load_trace_request(const std::filesystem::path& path) {
    const auto value = input::json(path);
    keys(value, {"start", "packet", "profile"});
    return {location(value.at("start")), packet_value(value.at("packet")), profile_value(value)};
}

ConnectionRequest load_connection_request(const std::filesystem::path& path) {
    const auto value = input::json(path);
    keys(value, {"client", "server", "packet"});
    return {value.at("client"), value.at("server"), packet_value(value.at("packet"))};
}

std::vector<ConnectionPolicy> load_connection_policies(const std::filesystem::path& path) {
    const auto document = input::json(path);
    keys(document, {"policies"});
    std::vector<ConnectionPolicy> result;
    std::set<std::string> ids;
    for (const auto& entry : array(document.at("policies"))) {
        keys(entry, {"id", "client", "server", "profile", "original", "require"});
        ConnectionPolicy policy{entry.at("id"), entry.at("client"), entry.at("server"),
            profile_value(entry), selector(entry.value("original", Json::object())),
            ConnectionRequirement::isolated};
        require(!policy.id.empty() && ids.insert(policy.id).second, "empty or duplicate policy id");
        require(policy.profile != Profile::unspecified, "connection policy requires tcp_syn or udp_first");
        const std::string requirement = entry.at("require");
        if (requirement == "all_connections") policy.requirement = ConnectionRequirement::always_reachable;
        else if (requirement == "some_connection") policy.requirement = ConnectionRequirement::reachable;
        else if (requirement == "no_new_connections") policy.requirement = ConnectionRequirement::no_new_connections;
        else require(requirement == "no_connection", "unknown connection requirement: " + requirement);
        result.push_back(std::move(policy));
    }
    require(!result.empty(), "policy file has no policies");
    return result;
}

} // namespace netproof
