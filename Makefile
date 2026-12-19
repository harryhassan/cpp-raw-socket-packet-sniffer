CXX := g++
CXXFLAGS := -std=c++17 -O2 -Wall -Wextra
BIN := bin

TARGETS := $(BIN)/task1_tcp_raw $(BIN)/task2_multi_raw $(BIN)/task3_ttl_len

.PHONY: all clean

all: $(TARGETS)

$(BIN):
	mkdir -p $(BIN)

$(BIN)/%: src/%.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $< -o $@

clean:
	rm -rf $(BIN)
