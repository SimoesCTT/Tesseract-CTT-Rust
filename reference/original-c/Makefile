CC = gcc
CFLAGS = -Wall -Wextra -O2 -Iinclude
LDFLAGS = -lcurl -lm

SRC = src/sqlmap-ctt.c src/ctt_resonance.c src/ctt_entropy.c src/ctt_convergence.c src/ctt_amplification.c
OBJ = $(SRC:.c=.o)
TARGET = sqlmap-ctt

all: $(TARGET)

$(TARGET): $(OBJ)
	$(CC) $(OBJ) -o $@ $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJ) $(TARGET)

install:
	sudo install -m 755 $(TARGET) /usr/bin/
