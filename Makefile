CC      = gcc
CFLAGS  = -std=c11 -O2 -Wall -Wextra -Wpedantic -Iinclude
SRCS    = src/main.c src/log_types.c src/metrics.c src/algorithms.c src/triage.c src/log_io.c src/benchmark.c src/tests.c

ifeq ($(OS),Windows_NT)
    TARGET  = log_analyzer.exe
    LDFLAGS = -lpsapi -lm
else
    TARGET  = log_analyzer
    LDFLAGS = -lm
endif

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS) $(LDFLAGS)

test: $(TARGET)
	./$(TARGET) --test

benchmark: $(TARGET)
	./$(TARGET) --benchmark results/benchmark_results.csv results/query_scaling.csv

clean:
	rm -f $(TARGET)
