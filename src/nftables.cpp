#include "input.hpp"

#include <algorithm>
#include <limits>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <set>

namespace netproof {
namespace {

using input::require;

struct Unsupported {};

void supported(bool condition) {
    if (!condition) throw Unsupported{};
}

unsigned protocol(const Json& value) {
    if (value.is_string()) return input::protocol(value.get<std::string>());
    return input::number(value, 255);
}

Interval address_range(const Json& value) {
    if (value.is_string()) {
        const auto address = value.get<std::string>();
        supported(!address.starts_with('@') && address.find(':') == std::string::npos);
        return parse_prefix(address).range();
    }
    if (value.contains("prefix")) {
        const auto& prefix = value.at("prefix");
        supported(prefix.at("addr").is_string());
        return Prefix{parse_ipv4(prefix.at("addr")), input::number(prefix.at("len"), 32)}.range();
    }
    throw Unsupported{};
}

Interval port_range(const Json& value) {
    if (value.is_number_integer()) {
        const auto port = input::number(value, 65535);
        return {port, port};
    }
    if (value.contains("range")) {
        const auto& range = value.at("range");
        supported(range.is_array() && range.size() == 2 &&
                  range[0].is_number_integer() && range[1].is_number_integer());
        Interval result{input::number(range[0], 65535), input::number(range[1], 65535)};
        require(result.first <= result.last, "reversed nftables port range");
        return result;
    }
    throw Unsupported{};
}

unsigned state_mask(const Json& value) {
    if (value.contains("set")) {
        supported(value.at("set").is_array());
        return state_mask(value.at("set"));
    }
    if (value.is_array()) {
        unsigned mask = 0;
        for (const auto& member : value) mask |= state_mask(member);
        supported(mask != 0);
        return mask;
    }
    if (value.is_number_integer()) {
        // The Linux UAPI bit positions differ from NetProof's internal enum.
        constexpr std::pair<unsigned, ConnectionState> states[] = {
            {NF_CT_STATE_INVALID_BIT, ConnectionState::invalid},
            {NF_CT_STATE_BIT(IP_CT_ESTABLISHED), ConnectionState::established},
            {NF_CT_STATE_BIT(IP_CT_RELATED), ConnectionState::related},
            {NF_CT_STATE_BIT(IP_CT_NEW), ConnectionState::new_}
        };
        auto remaining = input::number(value, std::numeric_limits<unsigned>::max());
        unsigned mask = 0;
        for (const auto& [bit, state] : states) {
            if (remaining & bit) mask |= static_cast<unsigned>(state);
            remaining &= ~bit;
        }
        supported(mask != 0 && remaining == 0);
        return mask;
    }
    supported(value.is_string());
    const auto state = value.get<std::string>();
    if (state == "new") return static_cast<unsigned>(ConnectionState::new_);
    if (state == "established") return static_cast<unsigned>(ConnectionState::established);
    if (state == "related") return static_cast<unsigned>(ConnectionState::related);
    if (state == "invalid") return static_cast<unsigned>(ConnectionState::invalid);
    throw Unsupported{};
}

bool matches_ipv4(const Json& value, const std::string& op) {
    const auto scalar = [](const Json& family) {
        if (family == "ipv4" || (family.is_number_integer() && family == NFPROTO_IPV4)) return true;
        if (family == "ipv6" || (family.is_number_integer() && family == NFPROTO_IPV6)) return false;
        throw Unsupported{};
    };
    const auto& members = value.contains("set") ? value.at("set") : value;
    if (op != "in") {
        supported(!value.contains("set"));
        return scalar(value) != (op == "!=");
    }
    supported(members.is_array() && !members.empty());
    bool ipv4 = false;
    for (const auto& family : members) ipv4 |= scalar(family);
    return ipv4;
}

void match(Predicate& predicate, const Json& expression) {
    const auto& left = expression.at("left");
    const auto& right = expression.at("right");
    const auto op = expression.at("op").get<std::string>();
    supported(op == "==" || op == "!=" || op == "in");
    const bool inverted = op == "!=";
    auto add_protocol = [&](unsigned proto, bool negated) {
        predicate.headers.push_back({Field::protocol, {proto, proto}, negated});
    };
    if (left.contains("payload")) {
        const auto& payload = left.at("payload");
        const auto layer = payload.value("protocol", "");
        const auto field = payload.value("field", "");
        supported(op != "in");
        if (layer == "ip" && (field == "saddr" || field == "daddr")) {
            predicate.headers.push_back({field == "saddr" ? Field::source : Field::destination,
                                         address_range(right), inverted});
        } else if (layer == "ip" && field == "protocol") {
            supported(right.is_string() || right.is_number_integer());
            add_protocol(protocol(right), inverted);
        } else if ((layer == "tcp" || layer == "udp") && (field == "sport" || field == "dport")) {
            const auto range = port_range(right);
            add_protocol(layer == "tcp" ? 6 : 17, false);
            predicate.headers.push_back({field == "sport" ? Field::source_port : Field::destination_port,
                                         range, inverted});
        } else {
            throw Unsupported{};
        }
    } else if (left.contains("meta")) {
        const auto key = left.at("meta").at("key").get<std::string>();
        if (key == "l4proto") {
            supported(op != "in" && (right.is_string() || right.is_number_integer()));
            add_protocol(protocol(right), inverted);
        } else if (key == "nfproto") {
            predicate.never |= !matches_ipv4(right, op);
        } else if (key == "iifname" || key == "oifname") {
            supported(op != "in" && right.is_string());
            const auto name = right.get<std::string>();
            supported(!name.empty() && name.find_first_of("*?@") == std::string::npos);
            auto& slot = key == "iifname" ? predicate.ingress : predicate.egress;
            supported(!slot);
            slot = name;
            if (key == "iifname") predicate.invert_ingress = inverted;
            else {
                predicate.invert_egress = inverted;
                predicate.require_egress = true;
            }
        } else {
            throw Unsupported{};
        }
    } else if (left.contains("ct")) {
        const auto& ct = left.at("ct");
        const auto key = ct.at("key").get<std::string>();
        if (!predicate.connection) predicate.connection.emplace();
        auto& tracked = *predicate.connection;
        if (key == "state") {
            supported(!tracked.states);
            tracked.states = state_mask(right);
            tracked.invert_states = inverted;
        } else if (key == "direction") {
            supported(op != "in" && !tracked.direction && (right == "original" || right == "reply"));
            tracked.direction = right == "original" ? Direction::original : Direction::reply;
            tracked.invert_direction = inverted;
        } else if (ct.value("dir", "") == "original" && op != "in" &&
                   (ct.value("family", "ip") == "ip")) {
            if (key == "daddr") tracked.original.push_back({Field::destination, address_range(right), inverted});
            else if (key == "proto-dst") tracked.original.push_back({Field::destination_port, port_range(right), inverted});
            else throw Unsupported{};
        } else {
            throw Unsupported{};
        }
    } else {
        throw Unsupported{};
    }
}

Rule parse_rule(const Json& saved, const Table& table, Origin origin, bool inet) {
    Rule rule;
    rule.origin = std::move(origin);
    rule.action = Action::next;
    const auto& expressions = saved.at("expr");
    require(expressions.is_array() && !expressions.empty(), "nftables rule must have an expression array");
    bool terminal = false;
    for (const auto& statement : expressions) {
        require(statement.is_object() && statement.size() == 1, "invalid nftables statement");
        const auto kind = statement.begin().key();
        const auto& value = statement.at(kind);
        try {
            supported(!terminal);
            if (kind == "match") {
                match(rule.predicate, value);
            } else if (kind == "counter") {
                supported(value.is_null() || (value.is_object() && !value.contains("name")));
            } else {
                terminal = true;
                if (kind == "accept" && value.is_null()) rule.action = Action::accept;
                else if (kind == "drop" && value.is_null()) rule.action = Action::drop;
                else if (kind == "return" && value.is_null()) rule.action = Action::return_;
                else if (kind == "continue" && value.is_null()) rule.action = Action::next;
                else if (kind == "reject") {
                    supported(value.is_null() || value.is_object());
                    if (value.is_object()) {
                        const auto type = value.value("type", "");
                        supported(type.empty() || type == "icmp" || type == "icmpx" || type == "tcp reset");
                    }
                    rule.action = Action::reject;
                } else if (kind == "jump" || kind == "goto") {
                    rule.target = value.at("target");
                    auto target = table.chains.find(rule.target);
                    supported(target != table.chains.end() && !target->second.policy);
                    rule.action = kind == "jump" ? Action::jump : Action::go_to;
                } else if (kind == "masquerade") {
                    supported(value.is_null() || (value.is_object() && value.empty()));
                    rule.action = Action::masquerade;
                } else if (kind == "dnat" || kind == "snat") {
                    const auto family = value.value("family", inet ? "" : "ip");
                    supported(!value.contains("flags") && value.contains("addr") && value.at("addr").is_string());
                    if (family == "ip6") {
                        rule.predicate.never = true;
                        continue;
                    }
                    supported(family == "ip");
                    rule.address = parse_ipv4(value.at("addr"));
                    if (value.contains("port")) {
                        const auto port = port_range(value.at("port"));
                        supported(port.first == port.last && port.first != 0);
                        const bool transport = std::any_of(rule.predicate.headers.begin(),
                            rule.predicate.headers.end(), [](const auto& term) {
                                return term.field == Field::protocol && !term.inverted &&
                                    term.range.first == term.range.last &&
                                    (term.range.first == 6 || term.range.first == 17);
                            });
                        supported(transport);
                        rule.port = static_cast<Port>(port.first);
                    }
                    rule.action = kind == "dnat" ? Action::dnat : Action::snat;
                } else {
                    throw Unsupported{};
                }
            }
        } catch (const Unsupported&) {
            rule.action = Action::unknown;
            rule.uncertainty = "unsupported nftables expression: " + kind;
            break;
        } catch (const std::exception& error) {
            rule.action = Action::unknown;
            rule.uncertainty = "unsupported nftables expression " + kind + ": " + error.what();
            break;
        }
    }
    return rule;
}

} // namespace

void import_nftables(Node& node, const std::filesystem::path& path) {
    const auto data = input::json(path);
    const auto& objects = data.at("nftables");
    require(objects.is_array(), "nftables JSON requires a list-ruleset array");
    std::set<std::pair<std::string, int>> priorities;
    for (std::string_view pass : {"table", "chain", "rule"}) {
        std::size_t index = 0;
        for (const auto& item : objects) {
            const auto position = ++index;
            require(item.is_object() && item.size() == 1, "invalid nftables ruleset object");
            const auto kind = item.begin().key();
            const auto& value = item.at(kind);
            const auto mark_unknown = [&](const Origin& origin) {
                if (!node.unsupported_table) node.unsupported_table = origin;
            };
            const auto family = value.value("family", "");
            const std::string table_name = family + "/" +
                value.value(kind == "table" ? "name" : "table", "");
            std::string name = value.value(kind == "rule" ? "chain" : "name", "");
            auto section = table_name + "/" + name + " object " + std::to_string(position);
            if (value.contains("handle")) section += " handle " + value.at("handle").dump();
            const Origin origin{path.string(), section, item.dump(), 0};
            if (family == "ip6") continue;
            if (kind != pass) {
                if (pass == "table" && kind != "chain" && kind != "rule" &&
                    kind != "metainfo" && kind != "set" && kind != "map" && kind != "element" &&
                    kind != "counter" && kind != "quota") mark_unknown(origin);
                if (pass == "table" && kind == "metainfo" && value.value("json_schema_version", 1) != 1)
                    mark_unknown(origin);
                continue;
            }
            if (family != "ip" && family != "inet") {
                mark_unknown(origin);
                continue;
            }
            if (kind == "table") {
                require(!name.empty() && node.tables.emplace(table_name, Table{}).second,
                        "missing or duplicate nftables table");
                if (value.contains("flags") && !value.at("flags").empty()) mark_unknown(origin);
                continue;
            }
            auto& table = node.tables.at(table_name);
            if (kind == "rule") {
                table.chains.at(name).rules.push_back(parse_rule(value, table, origin, family == "inet"));
                continue;
            }
            Chain chain;
            chain.origin = origin;
            if (value.contains("hook")) {
                const std::string hook = value.at("hook");
                const std::string type = value.at("type");
                const std::string policy = value.value("policy", "accept");
                const auto& raw_priority = value.at("prio");
                require(policy == "accept" || policy == "drop", "invalid nftables base policy");
                chain.policy = policy == "accept" ? Action::accept : Action::drop;
                if (!raw_priority.is_number_integer() ||
                    raw_priority < std::numeric_limits<int>::min() || raw_priority > std::numeric_limits<int>::max()) {
                    mark_unknown(origin);
                } else {
                    const int priority = raw_priority;
                    const bool nat = type == "nat";
                    const bool supported_hook = nat ? (((hook == "prerouting" || hook == "output") && priority == -100) ||
                        (hook == "postrouting" && priority == 100)) :
                        (type == "filter" && priority > -200 &&
                         (hook == "prerouting" || hook == "input" || hook == "forward" ||
                          hook == "postrouting" || hook == "output") &&
                         !(hook == "prerouting" && priority == -100) &&
                         !((hook == "input" || hook == "postrouting") && priority == 100));
                    if (!supported_hook || value.contains("dev") || value.contains("device") ||
                        !priorities.emplace(hook, priority).second) mark_unknown(origin);
                    else node.native_hooks.push_back({table_name, name, hook, priority, nat});
                }
            } else if (value.contains("policy") || value.contains("type")) {
                mark_unknown(origin);
            }
            require(!name.empty() && table.chains.emplace(name, std::move(chain)).second,
                    "missing or duplicate nftables chain");
        }
    }
    std::sort(node.native_hooks.begin(), node.native_hooks.end(), [](const auto& left, const auto& right) {
        return left.priority < right.priority;
    });
}

} // namespace netproof
