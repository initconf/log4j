# Changelog

Versions are git tags. Each section is the message of that release's commit in
the public repository.

## 1.0.0

First tagged release, for current Zeek (8.1 or later).

Changed behaviour:

- Domains found in exploit strings are no longer resolved by default. The
  lookup came from the sensor, and a DNS query for the attacker's domain is
  what attackers watch for. Set Log4j::resolve_domains = T for the old
  behaviour. The domain still goes to the Intel framework.
- Log4j::Attempt is raised once per client, server and header name in 15
  minutes (Log4j::attempt_suppress_for) instead of for every header.
- Nothing is printed to standard output any more.
- The package no longer adds a configuration file path of its own.

Fixes:

- The Base64 command in a URI is taken from what follows "Base64/", so it
  decodes whatever the length of the rest of the URI.
- Only real domains are added to the Intel framework as domains (before,
  "address:port" strings were added too), and a string that is not an
  address is no longer turned into one.
- The scripts load in bare mode. Cluster messages use Cluster::publish.

Other:

- Two unused scripts that were not loaded are removed.
- The test traces are now synthetic, built by tests/Traces/make-trace.py;
  they replace the earlier traces. Five self-contained tests, one of them a
  four-node cluster.
- README rewritten; zkg.meta has a summary, tags and a version dependency.
