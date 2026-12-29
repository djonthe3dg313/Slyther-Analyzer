CXX ?= g++
CXXFLAGS := -std=c++23 -O3 -Wall -Wextra -Werror -fPIC
LDFLAGS := -shared -lcrypto

all: libslyther_crypto.so

libslyther_crypto.so: slyther_crypto.cpp slyther_crypto.hpp
	$(CXX) $(CXXFLAGS) slyther_crypto.cpp $(LDFLAGS) -o libslyther_crypto.so

clean:
	rm -f libslyther_crypto.so
