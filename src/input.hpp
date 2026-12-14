#pragma once

#include "netproof/netproof.hpp"
#include <initializer_list>
#include <string_view>

namespace netproof::input {

std::string read(const std::filesystem::path& path);
Json json(const std::filesystem::path& path);
std::string terminal_text(std::string_view text);
void keys(const Json& object, std::initializer_list<std::string_view> allowed);
unsigned number(std::string_view text, unsigned maximum);
unsigned number(const Json& value, unsigned maximum);
Protocol protocol(const std::string& value);
Interval ports(const std::string& value);
void require(bool condition, const std::string& message);

} // namespace netproof::input
