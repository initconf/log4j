# @TEST-DOC: Attempt is raised once per client, server and header within attempt_suppress_for; with the suppression set to zero the repeated request is reported again.
#
# @TEST-EXEC: zeek -C -r $TRACES/log4j-attack.pcap $PACKAGE $FILES/test-site.zeek
# @TEST-EXEC: test "$(grep 'Log4j::Attempt' notice.log | grep -c 'USER-AGENT')" = "1"
# @TEST-EXEC: zeek -C -r $TRACES/log4j-attack.pcap $PACKAGE $FILES/test-site.zeek %INPUT
# @TEST-EXEC: test "$(grep 'Log4j::Attempt' notice.log | grep -c 'USER-AGENT')" = "2"

redef Log4j::attempt_suppress_for = 0 secs;
