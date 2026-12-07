cmake_minimum_required(VERSION 3.16)
project(dislmdb_cmake_consumer LANGUAGES C)

# Consumer of an *installed* DisLMDB through its CMake package config.
# DisLMDB_ROOT / CMAKE_PREFIX_PATH points at the install prefix.
find_package(DisLMDB 0.1 CONFIG REQUIRED)

add_executable(consumer ../consumer.c)
target_link_libraries(consumer PRIVATE DisLMDB::dislmdb)
