# @TEST-DOC: The package parses on its own, also from a directory of another name (as after zkg install), and works in bare mode.
#
# @TEST-EXEC: zeek --parse-only $PACKAGE
# @TEST-EXEC: zeek -b --parse-only $PACKAGE
# @TEST-EXEC: cp -r $PACKAGE installed-under-another-name
# @TEST-EXEC: zeek --parse-only ./installed-under-another-name
# @TEST-EXEC: zeek -b -C -r $TRACES/log4j-attack.pcap $PACKAGE $FILES/test-site.zeek %INPUT
# @TEST-EXEC: test "$(grep -c 'Log4j::CallBack	' notice.log)" = "1"
# @TEST-EXEC: test "$(grep -c 'Log4j::CallBackIP' notice.log)" = "2"
