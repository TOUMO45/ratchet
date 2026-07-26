"""External sinks for Ratchet findings. Additive-only integrations.

Nothing in this package is imported by the core pipeline (extract,
correlate, live, rules). Sinks are opt-in adapters the caller wires up
after findings are produced, so a broken sink cannot break a scan.
"""
