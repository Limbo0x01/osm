// The questions a client can ask. Answers are JSON.
#pragma once
#include <string>
#include <string_view>
#include <utility>
#include <vector>

class Store;
using Args = std::vector<std::pair<std::string, std::string>>;

// query throws std::invalid_argument if the question makes no sense. See docs/PROTOCOL.md for the questions.
std::string query(const Store& s, std::string_view op, const Args& args);
