CC      ?= gcc
CFLAGS  ?= -O3 -Wall -Wextra -std=c11 -march=native -msha -mavx2 -msse4.1 -pthread
LDFLAGS ?= -pthread -lcurl

TARGET   = duco-shani-miner
SRCS     = src/main.c src/sha1_shani.c src/pool.c
OBJS     = $(SRCS:.c=.o)

.PHONY: all clean test bench

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS)

src/%.o: src/%.c src/sha1_shani.h src/pool.h
	$(CC) $(CFLAGS) -c -o $@ $<

test: $(TARGET)
	./$(TARGET) --test

bench: $(TARGET)
	./$(TARGET) --bench

clean:
	rm -f $(OBJS) $(TARGET)
