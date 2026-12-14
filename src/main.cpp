#include "netproof/netproof.hpp"
#include "infra.hpp"

#include <iostream>
#include <string_view>

namespace {

constexpr auto usage =
    "Usage: uroct trace MODEL.json PACKET.json\n"
    "       uroct explain MODEL.json PACKET.json\n"
    "       uroct connect MODEL.json CONNECTION.json\n"
    "       uroct connect-diff BEFORE.json AFTER.json CONNECTION.json\n"
    "       uroct policy MODEL.json POLICIES.json [BASELINE.json]\n"
    "       uroct import SNAPSHOT.json\n"
    "       uroct validate SNAPSHOT.json\n"
    "       uroct inspect snapshot SNAPSHOT.json\n"
    "       uroct inspect compose COMPOSE.{json,yaml} [SNAPSHOT.json]\n"
    "       uroct policy --snapshot SNAPSHOT.json POLICIES.json [BASELINE.json]\n"
    "       uroct diff --snapshot BEFORE.json AFTER.json [POLICIES.json]\n"
    "       uroct replay SNAPSHOT.json CONNECTION.json [--text]\n"
    "       uroct verify MODEL.json QUERY.json\n"
    "       uroct diff BEFORE.json AFTER.json QUERY.json\n";

int emit(const netproof::Json& report) {
    std::cout << report.dump(2) << '\n';
    const auto& status = report.at("status");
    if (status == "invalid") return 2;
    if (status == "unknown") return 3;
    return status == "changed" || status == "violated" ? 1 : 0;
}

std::optional<int> offline_command(std::string_view command, int argc, char** argv) {
    using namespace netproof;
    using namespace netproof::infra;
    const auto mode = argc > 2 ? std::string_view(argv[2]) : "";
    try {
        if ((command == "import" || command == "validate") && argc == 3) {
            const auto snapshot = load_snapshot(argv[2]);
            if (command == "import") return emit(snapshot.report());
            return emit({{"schema", 1}, {"status", snapshot.findings.status()},
                         {"findings", snapshot.findings.entries}, {"assumptions", snapshot.assumptions}});
        }
        if (command == "inspect" && mode == "snapshot" && argc == 4)
            return emit(load_snapshot(argv[3]).report());
        if (command == "inspect" && mode == "compose" && (argc == 4 || argc == 5)) {
            const auto observed = argc == 5 ? std::optional(load_snapshot(argv[4])) : std::nullopt;
            return emit(inspect_compose(argv[3], observed ? &*observed : nullptr));
        }
        if (command == "policy" && mode == "--snapshot" && (argc == 5 || argc == 6)) {
            const auto baseline = argc == 6 ? std::optional(load_snapshot(argv[5])) : std::nullopt;
            return emit(infrastructure_policy(load_snapshot(argv[3]), argv[4], baseline ? &*baseline : nullptr));
        }
        if (command == "diff" && mode == "--snapshot" && (argc == 5 || argc == 6)) {
            const auto policy = argc == 6 ? std::optional(std::filesystem::path(argv[5])) : std::nullopt;
            return emit(diff_snapshots(load_snapshot(argv[3]), load_snapshot(argv[4]), policy));
        }
        if (command == "replay" && (argc == 4 || (argc == 5 && std::string_view(argv[4]) == "--text"))) {
            const auto snapshot = load_snapshot(argv[2]);
            if (snapshot.findings.status() != "ready") return emit(snapshot.report());
            const auto trace = connect(snapshot.model, load_connection_request(argv[3]));
            if (argc == 5) {
                std::cout << "Exchange " << trace.phase;
                if (!trace.detail.empty()) std::cout << " — " << input::terminal_text(trace.detail);
                std::cout << '\n';
                const std::array legs{"Initial", "Reply", "ACK"};
                for (std::size_t i = 0; i < trace.packets.size(); ++i)
                    std::cout << '\n' << legs.at(i) << '\n' << explain(trace.packets[i]);
            } else {
                std::cout << to_json(trace).dump(2) << '\n';
            }
            return trace.verdict == Verdict::unknown ? 3 : trace.verdict == Verdict::delivered ? 0 : 1;
        }
    } catch (const std::exception& error) {
        return emit({{"schema", 1}, {"status", "invalid"},
                     {"findings", Json::array({{{"category", "invalid_input"}, {"message", error.what()}}})}});
    }
    if (command == "import" || command == "inspect" || command == "validate" || command == "replay" ||
        ((command == "policy" || command == "diff") && mode == "--snapshot"))
        return emit({{"schema", 1}, {"status", "invalid"},
                     {"findings", Json::array({{{"category", "invalid_arguments"},
                         {"message", "see uroct --help for offline integration commands"}}})}});
    return std::nullopt;
}

} // namespace

int main(int argc, char** argv) {
    using namespace netproof;
    try {
        const std::string_view command = argc > 1 ? argv[1] : "";
        if (command == "--version" && argc == 2) {
            std::cout << "Uroctea v0.6.2-experimental (uroct)\n";
            return 0;
        }
        if (command == "--help" || command == "-h") {
            std::cout << usage;
            return 0;
        }
        if (auto result = offline_command(command, argc, argv)) return *result;
        if ((command == "trace" || command == "explain") && argc == 4) {
            const auto request = load_trace_request(argv[3]);
            const auto result = trace_profile(load_model(argv[2]), request);
            if (command == "explain") std::cout << explain(result);
            else std::cout << to_json(result).dump(2) << '\n';
            return result.verdict == Verdict::unknown ? 3 : 0;
        }
        if (command == "connect" && argc == 4) {
            const auto result = connect(load_model(argv[2]), load_connection_request(argv[3]));
            std::cout << to_json(result).dump(2) << '\n';
            if (result.verdict == Verdict::delivered) return 0;
            return result.verdict == Verdict::unknown ? 3 : 1;
        }
        if (command == "connect-diff" && argc == 5) {
            const auto request = load_connection_request(argv[4]);
            const auto before = connect(load_model(argv[2]), request);
            const auto after = connect(load_model(argv[3]), request);
            const bool known = before.verdict != Verdict::unknown && after.verdict != Verdict::unknown;
            const bool regression = before.verdict == Verdict::delivered && after.verdict != Verdict::delivered;
            const bool changed = (before.verdict == Verdict::delivered) != (after.verdict == Verdict::delivered);
            const Json result{{"status", !known ? "inconclusive" : changed ? "changed" : "same_reachability"},
                              {"regression", known && regression}, {"before", to_json(before)},
                              {"after", to_json(after)}};
            std::cout << result.dump(2) << '\n';
            return !known ? 3 : changed ? 1 : 0;
        }
        if (command == "verify" && argc == 4) {
            const auto result = verify(load_model(argv[2]), load_query(argv[3]));
            std::cout << result.dump(2) << '\n';
            if (result.at("status") == "proven") return 0;
            return result.at("status") == "violated" ? 1 : 3;
        }
        if (command == "policy" && (argc == 4 || argc == 5)) {
            const auto policies = load_connection_policies(argv[3]);
            const auto candidate = load_model(argv[2]);
            const auto baseline = argc == 5 ? std::optional(load_model(argv[4])) : std::nullopt;
            const auto result = check_connections(candidate, policies, baseline ? &*baseline : nullptr);
            std::cout << result.dump(2) << '\n';
            return result.at("status") == "satisfied" ? 0 : result.at("status") == "violated" ? 1 : 3;
        }
        if (command == "diff" && argc == 5) {
            const auto result = compare(load_model(argv[2]), load_model(argv[3]), load_query(argv[4]));
            std::cout << result.dump(2) << '\n';
            if (result.at("status") == "equivalent") return 0;
            return result.at("status") == "different" ? 1 : 3;
        }
        std::cerr << usage;
    } catch (const std::exception& error) {
        std::cerr << "uroct: " << netproof::input::terminal_text(error.what()) << '\n';
    }
    return 2;
}
