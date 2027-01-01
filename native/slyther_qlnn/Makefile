CXX ?= g++
CXXFLAGS := -std=c++23 -O3 -march=native -Wall -Wextra -Werror

all: kagome_spsc_bench qlma_shm_consumer qlma_shm_producer

kagome_spsc_bench: kagome_spsc_bench.cpp
	$(CXX) $(CXXFLAGS) kagome_spsc_bench.cpp -o kagome_spsc_bench

qlma_shm_consumer: qlma_shm_consumer.cpp qlma_shm_common.hpp
	$(CXX) $(CXXFLAGS) qlma_shm_consumer.cpp -lrt -lpthread -o qlma_shm_consumer

qlma_shm_producer: qlma_shm_producer.cpp qlma_shm_common.hpp
	$(CXX) $(CXXFLAGS) qlma_shm_producer.cpp -lrt -lpthread -o qlma_shm_producer

clean:
	rm -f kagome_spsc_bench qlma_shm_consumer qlma_shm_producer
