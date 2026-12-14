#include "../src/infra.hpp"

#include <algorithm>
#include <chrono>
#include <iostream>
#include <stdexcept>

int main(int argc, char** argv) {
    using namespace netproof;
    using namespace netproof::infra;
    using std::chrono::steady_clock;
    using Milliseconds = std::chrono::duration<double, std::milli>;
    constexpr unsigned repeats = 101;
    std::array<double, repeats> imports{}, checks{};
    const auto path = std::filesystem::path(argc == 2 ? argv[1] : "fixtures/infrastructure");
    std::size_t cases = 0, cells = 0, probes = 0;
    for (std::size_t i = 0; i < repeats; ++i) {
        auto start = steady_clock::now();
        const auto model = load_snapshot(path / "baseline.json");
        imports[i] = Milliseconds(steady_clock::now() - start).count();
        start = steady_clock::now();
        const auto report = infrastructure_policy(model, path / "policies.json");
        checks[i] = Milliseconds(steady_clock::now() - start).count();
        if (model.findings.status() != "ready" || report.at("status") != "satisfied")
            throw std::runtime_error("benchmark capture or policy failed");
        cases = cells = probes = 0;
        for (const auto& policy : report.at("policies")) {
            cases += policy.at("cases").size();
            for (const auto& item : policy.at("cases")) {
                cells += item.at("analysis").at("classified_cells").get<std::size_t>();
                probes += item.at("analysis").at("probes").get<std::size_t>();
            }
        }
    }
    std::sort(imports.begin(), imports.end());
    std::sort(checks.begin(), checks.end());
    std::cout << Json{{"iterations", repeats}, {"policy_cases", cases}, {"classified_cells", cells}, {"probes", probes},
                      {"median_import_ms", imports[repeats / 2]},
                      {"median_policy_ms", checks[repeats / 2]}}.dump() << '\n';
}
