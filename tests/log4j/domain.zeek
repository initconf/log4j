# @TEST-DOC: A domain in an exploit string is not resolved by default: it is remembered and goes to the Intel framework, and no callback address is invented for it.
#
# @TEST-EXEC: zeek -C -r $TRACES/log4j-attack.pcap $PACKAGE $FILES/test-site.zeek %INPUT > out
# @TEST-EXEC: btest-diff out
# @TEST-EXEC: ! grep 'Log4j::CallBackIP' notice.log | grep -q '198.51.100.10'

event zeek_done()
	{
	print "resolve_domains", Log4j::resolve_domains;
	print "malware_domains", Log4j::malware_domains;
	for ( t in Log4j::track_callback )
		if ( t$ip == 0.0.0.0 )
			print "unexpected placeholder address in track_callback";
	}
