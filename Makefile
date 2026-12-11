BUILD_DIR ?= build
CMAKE ?= cmake
CMAKE_ARGS ?=
.PHONY: all configure test benchmark release clean
all: configure
	$(CMAKE) --build $(BUILD_DIR) --parallel
configure:
	$(CMAKE) -S . -B $(BUILD_DIR) -DCMAKE_BUILD_TYPE=Release $(CMAKE_ARGS)
test: all
	ctest --test-dir $(BUILD_DIR) --output-on-failure
benchmark: all
	$(BUILD_DIR)/gpg-vanity benchmark
release: test
	cd $(BUILD_DIR) && cpack
clean:
	$(CMAKE) -E rm -rf $(BUILD_DIR)
