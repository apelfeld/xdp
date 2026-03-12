CFLAGS=-Wall -Werror


all: bin/reader bin/xdp.o

bin/xdp.o: xdp.c
	clang -g -O2 $(CFLAGS) -target bpf -c $^ -o $@

bin/reader: reader.c
	clang $(CFLAGS) $^ -lbpf -o $@

clean:
	rm -rf bin/*