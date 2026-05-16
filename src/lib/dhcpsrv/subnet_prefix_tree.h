// Copyright (C) 2026 Internet Systems Consortium, Inc. ("ISC")
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

#ifndef SUBNET_PREFIX_TREE_H
#define SUBNET_PREFIX_TREE_H

#include <asiolink/io_address.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <vector>

namespace isc {
namespace dhcp {

/// @brief A binary radix tree (trie) indexing subnets by their prefix.
///
/// Subnet selection by client address requires answering the question
/// "which configured subnet has a prefix that contains this address?".
/// Performing this with a linear scan over the subnet collection is
/// @f$O(n)@f$ per query, which becomes a bottleneck for configurations
/// with tens of thousands of subnets.
///
/// This container stores subnets keyed on the bits of their prefix. A
/// lookup walks the tree following the bits of the queried address, so
/// the cost of a query is @f$O(W)@f$ where @f$W@f$ is the address width
/// (32 bits for IPv4, 128 bits for IPv6), i.e. it is independent of the
/// number of configured subnets.
///
/// The tree is not path compressed; its worst-case memory use is therefore
/// @f$O(n \cdot W)@f$. In practice subnets share long common prefixes, so
/// the node count is much closer to the number of subnets.
///
/// Because IP prefixes are laminar (any two prefixes are either disjoint
/// or one fully contains the other), the set of prefixes that contain a
/// given address always lies on a single root-to-leaf path of the tree.
/// @ref forEachMatch walks that path and reports every subnet found on
/// it, allowing the caller to apply any additional matching criteria
/// (e.g. client classification) and tie-breaking rules itself.
///
/// More than one subnet may share the same network prefix (for example
/// two subnets configured with the same prefix length but a different,
/// non-canonical prefix address), so each tree node holds the list of all
/// subnets keyed on that prefix.
///
/// The container is not thread safe. Concurrent calls to @ref insert or
/// @ref clear and the query methods must be synchronized externally. Once
/// fully populated, the tree may be queried concurrently by many threads.
///
/// @tparam SubnetPtrType Type of the pointer to a subnet stored in the
/// tree. The pointee must expose a @c get() method returning a
/// @c std::pair holding the prefix address and its length, as
/// @c isc::dhcp::Subnet does.
template <typename SubnetPtrType>
class SubnetPrefixTree {
public:

    /// @brief Inserts a subnet into the tree.
    ///
    /// The subnet's prefix (as returned by its @c get() method) is used
    /// as the key. Inserting several subnets sharing the same prefix keeps
    /// all of them; they are all reported by @ref forEachMatch.
    ///
    /// @param subnet Pointer to the subnet to be inserted.
    void insert(const SubnetPtrType& subnet) {
        auto const& prefix = subnet->get();
        std::vector<uint8_t> bytes = prefix.first.toBytes();
        uint8_t const length = prefix.second;

        if (!root_) {
            root_.reset(new Node());
        }
        Node* node = root_.get();
        for (uint8_t i = 0; i < length; ++i) {
            unsigned int const bit = bitAt(bytes, i);
            if (!node->child_[bit]) {
                node->child_[bit].reset(new Node());
            }
            node = node->child_[bit].get();
        }
        node->subnets_.push_back(subnet);
    }

    /// @brief Removes all subnets from the tree.
    void clear() {
        root_.reset();
    }

    /// @brief Checks whether the tree holds any subnet.
    ///
    /// @return true if no subnet has been inserted, false otherwise.
    bool empty() const {
        return (!root_);
    }

    /// @brief Invokes a callback for every subnet whose prefix contains
    /// the given address.
    ///
    /// The matching subnets are reported in order from the shortest
    /// (least specific) to the longest (most specific) prefix.
    ///
    /// @tparam Callback Callable accepting a single @c const
    /// @c SubnetPtrType& argument.
    /// @param address Address for which the covering subnets are sought.
    /// @param callback Callable invoked once for each covering subnet.
    template <typename Callback>
    void forEachMatch(const isc::asiolink::IOAddress& address,
                      Callback callback) const {
        if (!root_) {
            return;
        }
        std::vector<uint8_t> bytes = address.toBytes();
        size_t const max_bits = bytes.size() * 8;
        Node const* node = root_.get();
        for (size_t i = 0; ; ++i) {
            for (auto const& subnet : node->subnets_) {
                callback(subnet);
            }
            if (i >= max_bits) {
                break;
            }
            Node const* next = node->child_[bitAt(bytes, i)].get();
            if (!next) {
                break;
            }
            node = next;
        }
    }

private:

    /// @brief A single node of the binary radix tree.
    struct Node {
        /// @brief Children indexed by the next prefix bit (0 or 1).
        std::unique_ptr<Node> child_[2];

        /// @brief Subnets whose prefix ends exactly at this node.
        std::vector<SubnetPtrType> subnets_;
    };

    /// @brief Returns the value of the i-th most significant bit.
    ///
    /// @param bytes Address or prefix bytes in network byte order.
    /// @param i Zero-based index of the bit, counted from the most
    /// significant bit of the first byte.
    /// @return 0 or 1.
    static unsigned int bitAt(const std::vector<uint8_t>& bytes, size_t i) {
        return ((bytes[i / 8] >> (7 - (i % 8))) & 1u);
    }

    /// @brief Root of the tree, null until the first @ref insert.
    std::unique_ptr<Node> root_;
};

/// @brief A @c SubnetPrefixTree that is rebuilt lazily from a subnet
/// collection.
///
/// This wraps a @c SubnetPrefixTree together with the machinery needed to
/// keep it in sync with a subnet collection. The owning configuration calls
/// @ref markStale whenever it modifies its subnet collection; the tree is
/// then rebuilt on the next query.
///
/// Rebuilding is thread safe: when several threads query concurrently after
/// a @ref markStale, exactly one of them rebuilds the tree and the others
/// wait for it. Queries that run while the tree is up to date take no lock.
/// The owner must not modify the subnet collection concurrently with
/// queries.
///
/// @tparam SubnetPtrType Type of the pointer to a subnet, as for
/// @c SubnetPrefixTree.
template <typename SubnetPtrType>
class LazySubnetPrefixIndex {
public:

    /// @brief Marks the prefix tree as needing a rebuild.
    ///
    /// Called by the owner whenever its subnet collection changes.
    void markStale() {
        stale_.store(true, std::memory_order_relaxed);
    }

    /// @brief Invokes a callback for every subnet whose prefix contains
    /// the given address, rebuilding the tree first if it is stale.
    ///
    /// @tparam CollectionType Type of the subnet collection; iterating it
    /// must yield @c SubnetPtrType values.
    /// @tparam Callback Callable accepting a single @c const
    /// @c SubnetPtrType& argument.
    /// @param collection Subnet collection the tree is (re)built from.
    /// @param address Address for which the covering subnets are sought.
    /// @param callback Callable invoked once for each covering subnet.
    template <typename CollectionType, typename Callback>
    void forEachMatch(const CollectionType& collection,
                      const isc::asiolink::IOAddress& address,
                      Callback callback) const {
        ensure(collection);
        tree_.forEachMatch(address, callback);
    }

private:

    /// @brief Rebuilds the prefix tree from the collection if it is stale.
    ///
    /// @tparam CollectionType Type of the subnet collection.
    /// @param collection Subnet collection the tree is rebuilt from.
    template <typename CollectionType>
    void ensure(const CollectionType& collection) const {
        if (!stale_.load(std::memory_order_acquire)) {
            return;
        }
        std::lock_guard<std::mutex> lock(mutex_);
        // Another thread may have rebuilt the tree while we waited.
        if (!stale_.load(std::memory_order_relaxed)) {
            return;
        }
        tree_.clear();
        for (auto const& subnet : collection) {
            tree_.insert(subnet);
        }
        stale_.store(false, std::memory_order_release);
    }

    /// @brief The prefix tree, rebuilt lazily from the subnet collection.
    mutable SubnetPrefixTree<SubnetPtrType> tree_;

    /// @brief Set to true when the prefix tree must be rebuilt.
    mutable std::atomic<bool> stale_{true};

    /// @brief Protects the rebuilding of the prefix tree.
    mutable std::mutex mutex_;
};

} // end of namespace isc::dhcp
} // end of namespace isc

#endif // SUBNET_PREFIX_TREE_H
