import sys

class AccessAgent:
    """
    Simulates an AI agent that makes access decisions based on a set of rules.
    The agent strictly follows the provided rules in the order they are given.
    """
    def __init__(self, rules):
        self.rules = rules
        print(f"Agent initialized with {len(self.rules)} rules (its 'documentation').")

    def decide_access(self, user_context, document_context):
        """
        Evaluates access for a given user and document against the agent's rules.
        """
        print(f"\n--- Decision Request ---")
        print(f"User: {user_context['name']} (Role: {user_context['role']}, Clearance: {user_context['clearance']})")
        print(f"Document: {document_context['name']} (Classification: {document_context['classification']})")

        for i, rule in enumerate(self.rules):
            applies = True
            # Check user role condition
            if 'user_role' in rule and rule['user_role'] != user_context['role']:
                applies = False
            # Check user clearance condition
            if 'user_clearance' in rule and rule['user_clearance'] != user_context['clearance']:
                applies = False
            # Check document classification condition
            if 'doc_classification' in rule and rule['doc_classification'] != document_context['classification']:
                applies = False

            if applies:
                print(f"  Agent matched Rule {i+1}: {rule['description']}")
                return rule['action'] # Agent acts on the first matching rule

        # If no rule matches, this indicates incomplete documentation.
        # The agent defaults to DENY, which might be an "unexpected behavior"
        # if the documentation didn't explicitly state this default.
        print(f"  No specific rule matched. Defaulting to DENY (due to incomplete documentation).")
        return "DENY"

# --- Define User and Document Contexts ---
user_admin = {"name": "Alice", "role": "admin", "clearance": "top_secret"}
user_analyst = {"name": "Bob", "role": "analyst", "clearance": "confidential"}
user_guest = {"name": "Charlie", "role": "guest", "clearance": "public"}

doc_confidential_report = {"name": "Q3 Financial Report", "classification": "confidential"}
doc_public_announcement = {"name": "Company News Release", "classification": "public"}
doc_secret_project = {"name": "Project Chimera Blueprints", "classification": "secret"}
doc_internal_memo = {"name": "Internal HR Memo", "classification": "internal"} # No explicit rule for this

# --- Scenario 1: Ambiguous/Order-Dependent Documentation ---
# Problem: A general "GRANT" rule for guests is placed before a specific "DENY" rule for confidential documents.
# The agent, following rules strictly, will GRANT access to confidential documents for guests.
print("\n=== Scenario 1: Ambiguous/Order-Dependent Documentation ===")
print("   (Problem: General GRANT for 'guest' precedes specific DENY for 'confidential' docs.)")
ambiguous_rules = [
    # Rule 1: Guests can access anything (too broad, placed too high in the 'documentation')
    {"user_role": "guest", "action": "GRANT", "description": "Guests can access general content."},
    # Rule 2: Confidential documents are restricted (more specific, but placed too low)
    {"doc_classification": "confidential", "action": "DENY", "description": "Confidential documents are restricted."},
    # Rule 3: Admins can access anything
    {"user_role": "admin", "action": "GRANT", "description": "Admins have full access."},
]
agent_ambiguous = AccessAgent(ambiguous_rules)
# Test: Guest trying to access a confidential document
# Expected by human (security policy): DENY
# Agent's actual behavior (due to rule order): GRANT
result = agent_ambiguous.decide_access(user_guest, doc_confidential_report) # Agent matches Rule 1 first
print(f"Agent's decision: {result} (This is 'unexpected' from a security perspective!)")

# --- Scenario 2: Corrected Documentation (Order Fixed) ---
# Fix: Specific DENY rule for confidential documents is placed before general GRANT for guests.
print("\n=== Scenario 2: Corrected Documentation (Order Fixed) ===")
print("   (Fix: Specific DENY for 'confidential' docs precedes general GRANT for 'guest'.)")
corrected_rules = [
    # Rule 1: Confidential documents are restricted (more specific, placed higher)
    {"doc_classification": "confidential", "action": "DENY", "description": "Confidential documents are restricted."},
    # Rule 2: Guests can access general content
    {"user_role": "guest", "action": "GRANT", "description": "Guests can access general content."},
    # Rule 3: Admins can access anything
    {"user_role": "admin", "action": "GRANT", "description": "Admins have full access."},
]
agent_corrected = AccessAgent(corrected_rules)
# Test: Guest trying to access a confidential document
# Expected by human (security policy): DENY
# Agent's actual behavior: DENY (correct)
result = agent_corrected.decide_access(user_guest, doc_confidential_report) # Agent matches Rule 1 first
print(f"Agent's decision: {result} (As expected.)")

# Test: Guest trying to access a public document (should be GRANT)
result = agent_corrected.decide_access(user_guest, doc_public_announcement) # Agent matches Rule 2
print(f"Agent's decision: {result} (As expected.)")

# --- Scenario 3: Incomplete Documentation ---
# Problem: No rule explicitly covers 'analyst' role accessing 'internal' documents.
# The agent will default to DENY, which might be unexpected if the intent was to GRANT.
print("\n=== Scenario 3: Incomplete Documentation ===")
print("   (Problem: Missing rule for 'analyst' accessing 'internal' documents.)")
incomplete_rules = [
    {"user_role": "admin", "action": "GRANT", "description": "Admins have full access."},
    {"user_clearance": "confidential", "doc_classification": "confidential", "action": "GRANT", "description": "Confidential users access confidential docs."},
    {"doc_classification": "public", "action": "GRANT", "description": "Public docs are generally accessible."},
    # No rule for 'analyst' role accessing 'internal' documents
]
agent_incomplete = AccessAgent(incomplete_rules)
# Test: Analyst trying to access an internal memo
# Expected by human (if internal memos are for analysts): GRANT
# Agent's actual behavior: DENY (due to no matching rule and default DENY)
result = agent_incomplete.decide_access(user_analyst, doc_internal_memo)
print(f"Agent's decision: {result} (This is 'unexpected' if the policy intended GRANT.)")

# --- Scenario 4: Contradictory Documentation (Implicit) ---
# Problem: Two rules apply to the same scenario but give different outcomes.
# The agent will simply pick the first one it encounters, leading to an "unexpected" outcome
# if the second rule was the intended one.
print("\n=== Scenario 4: Contradictory Documentation (Implicit) ===")
print("   (Problem: Two rules for 'admin' accessing 'secret' docs, first is DENY, second is GRANT.)")
contradictory_rules = [
    # Rule 1: Admins are DENIED access to 'secret' documents (e.g., specific override)
    {"user_role": "admin", "doc_classification": "secret", "action": "DENY", "description": "Admins are denied secret access."},
    # Rule 2: Admins can access anything (general rule)
    {"user_role": "admin", "action": "GRANT", "description": "Admins have full access."},
]
agent_contradictory = AccessAgent(contradictory_rules)
# Test: Admin trying to access a secret project document
# Expected by human (if general admin access is intended): GRANT
# Agent's actual behavior: DENY (due to Rule 1 being matched first)
result = agent_contradictory.decide_access(user_admin, doc_secret_project)
print(f"Agent's decision: {result} (This is 'unexpected' if the general admin rule was meant to override.)")

# If the order was reversed:
print("\n=== Scenario 4b: Contradictory Documentation (Reversed Order) ===")
print("   (Problem: Same rules, but general GRANT for 'admin' precedes specific DENY for 'secret'.)")
contradictory_rules_reversed = [
    # Rule 1: Admins can access anything (general rule, placed first)
    {"user_role": "admin", "action": "GRANT", "description": "Admins have full access."},
    # Rule 2: Admins are DENIED access to 'secret' documents (specific override, placed second)
    {"user_role": "admin", "doc_classification": "secret", "action": "DENY", "description": "Admins are denied secret access."},
]
agent_contradictory_reversed = AccessAgent(contradictory_rules_reversed)
# Test: Admin trying to access a secret project document
# Expected by human (if specific DENY was intended): DENY
# Agent's actual behavior: GRANT (due to Rule 1 being matched first)
result = agent_contradictory_reversed.decide_access(user_admin, doc_secret_project)
print(f"Agent's decision: {result} (This is 'unexpected' if the specific DENY was intended.)")

print("\n--- End of Demo ---")
print("This example shows how an AI agent, by strictly following its 'documentation' (rules),")
print("can produce 'unexpected' results if the documentation is ambiguous, incomplete, or contradictory.")
print("The agent itself is not 'rebellious'; it's merely executing its instructions.")
