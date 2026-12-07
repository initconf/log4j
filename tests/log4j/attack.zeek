# @TEST-DOC: The whole chain on one trace: exploit strings in headers (plain and obfuscated), in a URI with a Base64 command, and in a POST; the callback address is extracted and the attacked server's connection to it is reported. A repeated attempt, an ordinary request and a connection to the callback host on another port raise nothing more.
#
# @TEST-EXEC: zeek -C -r $TRACES/log4j-attack.pcap $PACKAGE $FILES/test-site.zeek %INPUT > out
# @TEST-EXEC: zeek-cut id.orig_h id.resp_h id.resp_p note src < notice.log > notes.out
# @TEST-EXEC: btest-diff notes.out
# @TEST-EXEC: zeek-cut note msg < notice.log | grep -E 'Attempt|POST|Base64Callback' > messages.out
# @TEST-EXEC: btest-diff messages.out
# @TEST-EXEC: grep -q 'Decoded as echo test1' notice.log
# Callback addresses are added to the Intel framework, and the later connection to one is an intel hit:
# @TEST-EXEC: zeek-cut seen.indicator sources < intel.log | sort -u > intel.out
# @TEST-EXEC: btest-diff intel.out
# Nothing is printed, and nothing went wrong:
# @TEST-EXEC: test ! -s out
# @TEST-EXEC: test ! -f reporter.log
