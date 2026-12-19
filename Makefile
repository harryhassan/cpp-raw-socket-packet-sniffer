CXX := g++
CXXFLAGS := -std=c++17 -O2 -Wall -Wextra
BIN := bin

TARGETS := $(BIN)/post_lab_task1 $(BIN)/post_lab_task2 $(BIN)/post_lab_task3

.PHONY: all clean

all: $(TARGETS)

$(BIN):
	mkdir -p $(BIN)

$(BIN)/%: src/%.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $< -o $@

clean:
	rm -rf $(BIN)
