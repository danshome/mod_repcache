// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdio>
#include <cstdlib>

#define CHECK(expr) do { if (!(expr)) {std::fprintf(stderr,"failed line %d\n",__LINE__); std::abort();} } while(false)
