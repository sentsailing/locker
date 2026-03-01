"""
Multi-Party Computation (Simple 2-Party Addition)
=================================================
Category: Advanced / MPC
Security Level: Information-theoretically secure (additive sharing)
Use Case: Multiple parties compute a function on their combined inputs
          without revealing individual inputs to each other.
Trade-offs:
  + No trusted third party needed
  + Each party learns only the final result, not other inputs
  + Additive secret sharing is simple and efficient
  - Communication rounds increase with complexity
  - General MPC (garbled circuits, etc.) is much slower
  - This demo shows only the simplest form (additive sharing)

Protocol (2-party addition):
  1. Alice has secret a, Bob has secret b
  2. Alice splits a into random shares: a1, a2 (where a1 + a2 = a mod p)
  3. Alice sends a2 to Bob, keeps a1
  4. Bob splits b into: b1, b2 (where b1 + b2 = b mod p)
  5. Bob sends b1 to Alice, keeps b2
  6. Alice computes local_sum_A = a1 + b1
  7. Bob computes local_sum_B = a2 + b2
  8. They exchange local sums: result = local_sum_A + local_sum_B = a + b
"""

import secrets


PRIME = 2**127 - 1  # Mersenne prime for the finite field


class Party:
    """Represents a party in the MPC protocol."""

    def __init__(self, name: str, secret_value: int):
        self.name = name
        self.secret = secret_value % PRIME
        self.shares_received: list[int] = []
        self.own_share: int = 0

    def create_additive_shares(self, num_parties: int, own_index: int = 0) -> list[int]:
        """Split secret into additive shares (one per party)."""
        shares = [secrets.randbelow(PRIME) for _ in range(num_parties)]
        # Adjust own share so all shares sum to secret
        current_sum = sum(shares) % PRIME
        shares[own_index] = (shares[own_index] + self.secret - current_sum) % PRIME
        self.own_share = shares[own_index]
        return shares

    def receive_share(self, share: int) -> None:
        """Receive a share from another party."""
        self.shares_received.append(share)

    def compute_local_sum(self) -> int:
        """Sum all shares held by this party."""
        total = self.own_share
        for s in self.shares_received:
            total = (total + s) % PRIME
        return total


def two_party_addition(a: int, b: int) -> tuple[int, dict]:
    """
    Compute a + b using 2-party MPC.

    Neither party learns the other's input.
    Returns (result, protocol_trace).
    """
    alice = Party("Alice", a)
    bob = Party("Bob", b)

    # Step 1: Each party creates additive shares
    alice_shares = alice.create_additive_shares(2, own_index=0)  # Alice keeps index 0
    bob_shares = bob.create_additive_shares(2, own_index=1)      # Bob keeps index 1

    # Step 2: Exchange shares
    # alice_shares[i] is the share destined for party i
    # bob_shares[i] is the share destined for party i
    bob.receive_share(alice_shares[1])    # Bob gets his share of Alice's secret
    alice.receive_share(bob_shares[0])    # Alice gets her share of Bob's secret

    # Step 3: Compute local sums
    alice_local = alice.compute_local_sum()
    bob_local = bob.compute_local_sum()

    # Step 4: Combine
    result = (alice_local + bob_local) % PRIME

    trace = {
        "alice_shares": alice_shares,
        "bob_shares": bob_shares,
        "alice_local_sum": alice_local,
        "bob_local_sum": bob_local,
        "result": result,
    }

    return result, trace


def multi_party_sum(values: list[int]) -> tuple[int, list[list[int]]]:
    """
    Compute the sum of all values using N-party MPC.

    Each party only learns the final sum, not individual inputs.
    Returns (result, all_share_matrices).
    """
    n = len(values)
    parties = [Party(f"P{i}", v) for i, v in enumerate(values)]

    # Each party creates N shares (keeping their own index)
    all_shares = [p.create_additive_shares(n, own_index=i) for i, p in enumerate(parties)]

    # Distribute shares
    for i, party in enumerate(parties):
        for j, shares in enumerate(all_shares):
            if i != j:
                party.receive_share(shares[i])

    # Compute local sums
    local_sums = [p.compute_local_sum() for p in parties]

    # Combine
    result = sum(local_sums) % PRIME

    return result, all_shares


if __name__ == "__main__":
    print("Multi-Party Computation Demo\n")

    # 2-party addition
    a, b = 42, 58
    result, trace = two_party_addition(a, b)
    print(f"2-Party Addition: {a} + {b} = {result}")
    print(f"  Alice sees shares: {trace['alice_shares']}")
    print(f"  Bob sees shares:   {trace['bob_shares']}")
    print(f"  Neither learns the other's input!\n")

    # Multi-party sum
    values = [10, 20, 30, 40, 50]
    result, shares = multi_party_sum(values)
    print(f"5-Party Sum: sum({values}) = {result}")
    print(f"  Expected: {sum(values)}")
