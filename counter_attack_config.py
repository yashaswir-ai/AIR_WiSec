# Counter-Attack Configuration
# WARNING: Counter-attack has limited effectiveness and hardware risks
# Read COUNTER_ATTACK_THEORY.md before enabling

# Set to True to enable counter-attack (disabled by default for safety)
COUNTER_ATTACK_ENABLED = False

# Counter-attack mode:
# "post_attack": Only help reconnection AFTER attack stops (SAFER, recommended)
# "during_attack": Try to help during attack (DANGEROUS, not recommended)
COUNTER_ATTACK_MODE = "during_attack"

# Rate limiting (packets per second)
# Lower = safer for hardware, higher = might be more effective but risky
# Recommended: 5-10 for post_attack, DO NOT exceed 20
MAX_PACKETS_PER_SECOND = 10

# Single thread mode (strongly recommended)
# True: Only one counter-attack thread at a time (SAFE)
# False: Multiple threads (DANGEROUS - can damage NIC)
SINGLE_THREAD_MODE = True

# Maximum counter-attack duration (seconds)
# How long to help clients reconnect after attack stops
MAX_COUNTER_ATTACK_DURATION = 10

# Cooldown between counter-attacks (seconds)
# Minimum time between counter-attack activations
COUNTER_ATTACK_COOLDOWN = 5
