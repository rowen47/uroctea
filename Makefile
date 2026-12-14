CXX ?= g++
AR ?= ar
BUILD ?= build
CPPFLAGS += -Iinclude
CXXFLAGS ?= -O2 -g
CXXFLAGS += -std=c++20 -Wall -Wextra -Wpedantic -MMD -MP
LIB_OBJECTS := $(addprefix $(BUILD)/,input.o iptables.o nftables.o engine.o)
INTEGRATION_OBJECTS := $(addprefix $(BUILD)/,snapshot.o compose.o integration.o)
PKG_CONFIG ?= pkg-config
YAML_CXXFLAGS ?= $(shell $(PKG_CONFIG) --cflags yaml-cpp 2>/dev/null)
YAML_LIBS ?= $(shell $(PKG_CONFIG) --libs yaml-cpp 2>/dev/null)

.PHONY: all test test-evidence benchmark benchmark-integration benchmark-v05 reference check-yaml
all: $(BUILD)/uroct

$(BUILD):
	mkdir -p $@

$(BUILD)/%.o: src/%.cpp | $(BUILD)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

$(BUILD)/liburoctea.a: $(LIB_OBJECTS)
	$(AR) rcs $@ $^

$(BUILD)/compose.o: CPPFLAGS += $(YAML_CXXFLAGS)
$(BUILD)/compose.o $(BUILD)/uroct $(BUILD)/benchmark_infrastructure: | check-yaml

check-yaml:
	@$(PKG_CONFIG) --exists yaml-cpp || { \
		echo "Uroctea build requires pkg-config and yaml-cpp development files (Debian: pkg-config libyaml-cpp-dev)." >&2; \
		exit 1; \
	}

$(BUILD)/uroct: $(BUILD)/main.o $(INTEGRATION_OBJECTS) $(BUILD)/liburoctea.a
	$(CXX) $(LDFLAGS) $^ $(YAML_LIBS) -o $@

$(BUILD)/test_engine.o: tests/test_engine.cpp | $(BUILD)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

$(BUILD)/test_engine: $(BUILD)/test_engine.o $(BUILD)/liburoctea.a
	$(CXX) $(LDFLAGS) $^ -o $@

test: $(BUILD)/uroct $(BUILD)/test_engine
	$(BUILD)/test_engine
	python3 tests/test_cli.py $(BUILD)/uroct
	python3 tests/test_v03.py $(BUILD)/uroct
	python3 tests/test_integration.py $(BUILD)/uroct
	python3 tests/test_v05.py $(BUILD)/uroct
	python3 tests/test_security.py $(BUILD)/uroct
	python3 tests/test_reports.py $(BUILD)/uroct

# Retained guest reports are available in the private validation checkout.
test-evidence: $(BUILD)/uroct
	python3 tests/test_capture_replay.py $(BUILD)/uroct
	python3 tests/test_vm_workflow.py
	python3 tests/test_v06.py $(BUILD)/uroct
	python3 tests/test_v061.py $(BUILD)/uroct
	python3 tests/test_v062.py $(BUILD)/uroct
	python3 tests/docker_v062_evidence.py --binary $(BUILD)/uroct
	python3 tests/kernel_v05.py --self-test
	python3 tests/kernel_matrix.py --self-test
	python3 tests/kernel_suite.py --self-test

reference: $(BUILD)/uroct
	python3 tests/reference_xml.py $(BUILD)/uroct

benchmark: $(BUILD)/test_engine
	$(BUILD)/test_engine --benchmark

$(BUILD)/benchmark_infrastructure.o: tests/benchmark_infrastructure.cpp | $(BUILD)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

$(BUILD)/benchmark_infrastructure: $(BUILD)/benchmark_infrastructure.o $(INTEGRATION_OBJECTS) $(BUILD)/liburoctea.a
	$(CXX) $(LDFLAGS) $^ $(YAML_LIBS) -o $@

benchmark-integration: $(BUILD)/benchmark_infrastructure
	$(BUILD)/benchmark_infrastructure

benchmark-v05: $(BUILD)/benchmark_infrastructure
	$(BUILD)/benchmark_infrastructure fixtures/v05

-include $(wildcard $(BUILD)/*.d)
