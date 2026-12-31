CXX ?= g++
CXXFLAGS := -std=c++23 -O3 -Wall -Wextra -Werror -fPIC
LDFLAGS := -shared -lcrypto -lm

all: libslyther_algos.so

libslyther_algos.so: slyther_algos.cpp slyther_algos.hpp
	$(CXX) $(CXXFLAGS) slyther_algos.cpp $(LDFLAGS) -o libslyther_algos.so

clean:
	rm -f libslyther_algos.so
