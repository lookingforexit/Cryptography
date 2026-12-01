add_executable(sender sender.cpp)
add_executable(receiver receiver.cpp)
add_executable(demo demo.cpp)

target_link_libraries(sender PRIVATE lib4)
target_link_libraries(receiver PRIVATE lib4)
target_link_libraries(demo PRIVATE lib4)
