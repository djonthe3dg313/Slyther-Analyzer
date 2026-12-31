CXX ?= g++
CXXFLAGS := -std=c++23 -O3 -Wall -Wextra -Werror -fPIC
LDFLAGS := -shared -lcrypto

all: libslyther_pqc_extra.so

libslyther_pqc_extra.so: slyther_pqc_extra.cpp slyther_pqc_extra.hpp
	$(CXX) $(CXXFLAGS) slyther_pqc_extra.cpp $(LDFLAGS) -o libslyther_pqc_extra.so

clean:
	rm -f libslyther_pqc_extra.so
