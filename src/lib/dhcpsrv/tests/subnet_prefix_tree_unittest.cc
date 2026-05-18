// Copyright (C) 2026 Internet Systems Consortium, Inc. ("ISC")
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

#include <config.h>

#include <asiolink/io_address.h>
#include <dhcpsrv/subnet_prefix_tree.h>

#include <gtest/gtest.h>

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

using namespace isc::asiolink;
using namespace isc::dhcp;

namespace {

/// @brief Minimal stand-in for a subnet, exposing only what the
/// @c SubnetPrefixTree requires.
struct FakeSubnet {
    /// @brief Constructor.
    ///
    /// @param prefix Prefix address.
    /// @param length Prefix length.
    /// @param id Arbitrary identifier used to recognize the subnet in tests.
    FakeSubnet(const IOAddress& prefix, uint8_t length, int id)
        : prefix_(prefix), length_(length), id_(id) {
    }

    /// @brief Returns the prefix of the subnet.
    std::pair<IOAddress, uint8_t> get() const {
        return (std::make_pair(prefix_, length_));
    }

    IOAddress prefix_;
    uint8_t length_;
    int id_;
};

using FakeSubnetPtr = std::shared_ptr<FakeSubnet>;
using Tree = SubnetPrefixTree<FakeSubnetPtr>;

/// @brief Convenience for building a subnet pointer.
FakeSubnetPtr
makeSubnet(const std::string& prefix, uint8_t length, int id) {
    return (std::make_shared<FakeSubnet>(IOAddress(prefix), length, id));
}

/// @brief Returns the identifiers of all subnets covering an address.
///
/// The identifiers are returned in the order in which the tree reports
/// them, i.e. from the least to the most specific prefix.
std::vector<int>
matchingIds(const Tree& tree, const std::string& address) {
    std::vector<int> ids;
    tree.forEachMatch(IOAddress(address), [&ids](const FakeSubnetPtr& subnet) {
        ids.push_back(subnet->id_);
    });
    return (ids);
}

// An empty tree reports no matches and is recognized as empty.
TEST(SubnetPrefixTreeTest, empty) {
    Tree tree;
    EXPECT_TRUE(tree.empty());
    EXPECT_TRUE(matchingIds(tree, "192.0.2.1").empty());
    EXPECT_TRUE(matchingIds(tree, "2001:db8::1").empty());

    tree.insert(makeSubnet("192.0.2.0", 24, 1));
    EXPECT_FALSE(tree.empty());
}

// A single IPv4 subnet matches only addresses within its prefix.
TEST(SubnetPrefixTreeTest, singleSubnet4) {
    Tree tree;
    tree.insert(makeSubnet("192.0.2.0", 24, 7));

    EXPECT_EQ(std::vector<int>({7}), matchingIds(tree, "192.0.2.0"));
    EXPECT_EQ(std::vector<int>({7}), matchingIds(tree, "192.0.2.123"));
    EXPECT_EQ(std::vector<int>({7}), matchingIds(tree, "192.0.2.255"));

    EXPECT_TRUE(matchingIds(tree, "192.0.1.255").empty());
    EXPECT_TRUE(matchingIds(tree, "192.0.3.0").empty());
    EXPECT_TRUE(matchingIds(tree, "10.0.0.1").empty());
}

// Nested IPv4 prefixes are all reported, ordered from the shortest to
// the longest prefix.
TEST(SubnetPrefixTreeTest, nestedSubnets4) {
    Tree tree;
    tree.insert(makeSubnet("10.0.0.0", 8, 1));
    tree.insert(makeSubnet("10.1.0.0", 16, 2));
    tree.insert(makeSubnet("10.1.2.0", 24, 3));

    // An address inside the most specific prefix matches all three.
    EXPECT_EQ(std::vector<int>({1, 2, 3}), matchingIds(tree, "10.1.2.5"));

    // An address only inside the two shorter prefixes.
    EXPECT_EQ(std::vector<int>({1, 2}), matchingIds(tree, "10.1.3.5"));

    // An address only inside the shortest prefix.
    EXPECT_EQ(std::vector<int>({1}), matchingIds(tree, "10.2.3.4"));

    // An address outside all prefixes.
    EXPECT_TRUE(matchingIds(tree, "11.0.0.1").empty());
}

// Disjoint IPv4 prefixes never match the same address.
TEST(SubnetPrefixTreeTest, disjointSubnets4) {
    Tree tree;
    tree.insert(makeSubnet("192.0.2.0", 24, 1));
    tree.insert(makeSubnet("192.0.3.0", 24, 2));
    tree.insert(makeSubnet("10.0.0.0", 24, 3));

    EXPECT_EQ(std::vector<int>({1}), matchingIds(tree, "192.0.2.7"));
    EXPECT_EQ(std::vector<int>({2}), matchingIds(tree, "192.0.3.7"));
    EXPECT_EQ(std::vector<int>({3}), matchingIds(tree, "10.0.0.7"));
}

// A zero-length prefix (default route) covers every IPv4 address.
TEST(SubnetPrefixTreeTest, defaultRoute4) {
    Tree tree;
    tree.insert(makeSubnet("0.0.0.0", 0, 1));
    tree.insert(makeSubnet("192.0.2.0", 24, 2));

    EXPECT_EQ(std::vector<int>({1, 2}), matchingIds(tree, "192.0.2.1"));
    EXPECT_EQ(std::vector<int>({1}), matchingIds(tree, "10.20.30.40"));
}

// A host prefix (/32) matches a single IPv4 address.
TEST(SubnetPrefixTreeTest, hostPrefix4) {
    Tree tree;
    tree.insert(makeSubnet("192.0.2.5", 32, 1));

    EXPECT_EQ(std::vector<int>({1}), matchingIds(tree, "192.0.2.5"));
    EXPECT_TRUE(matchingIds(tree, "192.0.2.4").empty());
    EXPECT_TRUE(matchingIds(tree, "192.0.2.6").empty());
}

// Several subnets sharing the same network prefix are all reported. This
// happens, for example, when two subnets are configured with the same
// prefix length but a different (non-canonical) prefix address.
TEST(SubnetPrefixTreeTest, multipleSubnetsSamePrefix) {
    Tree tree;
    tree.insert(makeSubnet("192.0.2.0", 24, 1));
    tree.insert(makeSubnet("192.0.2.128", 24, 2));

    EXPECT_EQ(std::vector<int>({1, 2}), matchingIds(tree, "192.0.2.1"));
}

// Clearing the tree removes all subnets.
TEST(SubnetPrefixTreeTest, clear) {
    Tree tree;
    tree.insert(makeSubnet("192.0.2.0", 24, 1));
    tree.insert(makeSubnet("2001:db8::", 32, 2));
    ASSERT_FALSE(tree.empty());

    tree.clear();
    EXPECT_TRUE(tree.empty());
    EXPECT_TRUE(matchingIds(tree, "192.0.2.1").empty());
}

// Nested IPv6 prefixes are all reported, ordered from the shortest to
// the longest prefix.
TEST(SubnetPrefixTreeTest, nestedSubnets6) {
    Tree tree;
    tree.insert(makeSubnet("2001:db8::", 32, 1));
    tree.insert(makeSubnet("2001:db8:1::", 48, 2));
    tree.insert(makeSubnet("2001:db8:1:2::", 64, 3));

    EXPECT_EQ(std::vector<int>({1, 2, 3}),
              matchingIds(tree, "2001:db8:1:2::abcd"));
    EXPECT_EQ(std::vector<int>({1, 2}),
              matchingIds(tree, "2001:db8:1:3::1"));
    EXPECT_EQ(std::vector<int>({1}), matchingIds(tree, "2001:db8:9::1"));
    EXPECT_TRUE(matchingIds(tree, "2001:db9::1").empty());
}

// A host prefix (/128) matches a single IPv6 address.
TEST(SubnetPrefixTreeTest, hostPrefix6) {
    Tree tree;
    tree.insert(makeSubnet("2001:db8::5", 128, 1));

    EXPECT_EQ(std::vector<int>({1}), matchingIds(tree, "2001:db8::5"));
    EXPECT_TRUE(matchingIds(tree, "2001:db8::4").empty());
    EXPECT_TRUE(matchingIds(tree, "2001:db8::6").empty());
}

// A large fan of disjoint /24 prefixes is resolved correctly.
TEST(SubnetPrefixTreeTest, manySubnets4) {
    Tree tree;
    for (int i = 0; i < 256; ++i) {
        tree.insert(makeSubnet("10.0." + std::to_string(i) + ".0", 24, i));
    }
    for (int i = 0; i < 256; ++i) {
        EXPECT_EQ(std::vector<int>({i}),
                  matchingIds(tree, "10.0." + std::to_string(i) + ".42"));
    }
    EXPECT_TRUE(matchingIds(tree, "10.1.0.42").empty());
}

} // end of anonymous namespace
