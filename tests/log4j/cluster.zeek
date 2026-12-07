# @TEST-DOC: Cluster (manager, proxy, 2 workers, ZeroMQ): worker-1 sees only the exploit attempts, worker-2 only the attacked server's connection to the callback address. The callback target reaches worker-2 through the manager, and the notices are the same as in a standalone run.
#
# @TEST-REQUIRES: have-zeromq
# @TEST-GROUP: cluster
#
# @TEST-PORT: XPUB_PORT
# @TEST-PORT: XSUB_PORT
# @TEST-PORT: LOG_PULL_PORT
#
# @TEST-EXEC: chmod +x ./check-log.sh
# The nodes run in subdirectories with ".." on ZEEKPATH: make the package loadable from
# there by a fixed name, whatever the checkout directory is called.
# @TEST-EXEC: ln -s $PACKAGE package-under-test
# @TEST-EXEC: cp $FILES/zeromq/cluster-layout-no-logger.zeek cluster-layout.zeek
# @TEST-EXEC: cp $FILES/zeromq/test-bootstrap.zeek zeromq-test-bootstrap.zeek
# @TEST-EXEC: cp $FILES/test-site.zeek test-site.zeek
#
# @TEST-EXEC: btest-bg-run manager  "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=manager  zeek -b ../manager.zeek >out"
# @TEST-EXEC: btest-bg-run proxy    "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=proxy    zeek -b ../node.zeek >out"
# @TEST-EXEC: btest-bg-run worker-1 "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=worker-1 zeek -b -C -r $TRACES/log4j-attempts.pcap ../worker-1.zeek >out"
# @TEST-EXEC: btest-bg-run worker-2 "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=worker-2 zeek -b -C -r $TRACES/log4j-callback.pcap ../worker-2.zeek >out"
#
# @TEST-EXEC: btest-bg-wait 90
#
# @TEST-EXEC: zeek-cut id.orig_h id.resp_h id.resp_p note src < manager/notice.log | sort > notes.out
# @TEST-EXEC: btest-diff notes.out
# @TEST-EXEC: test "$(grep -vc '^#' manager/notice.log)" = "9"

# @TEST-START-FILE common.zeek
@load ./zeromq-test-bootstrap
@load base/frameworks/cluster
@load base/protocols/conn

@load package-under-test
@load test-site

redef Log::default_rotation_interval = 0sec;
redef Log::flush_interval = 0.01sec;

global finish: event() &is_used;
# @TEST-END-FILE

# @TEST-START-FILE manager.zeek
@load ./common.zeek

global nodes_down: set[string] = { "manager" };
global done = F;

event check_log()
	{
	if ( ! done && file_size("DONE") < 0 )
		system("../check-log.sh");
	if ( file_size("DONE") >= 0 )
		done = T;
	if ( done )
		{
		Cluster::publish(Cluster::worker_topic, finish);
		Cluster::publish(Cluster::proxy_topic, finish);
		}
	schedule 0.2sec { check_log() };
	}

event Cluster::node_down(name: string, id: string)
	{
	add nodes_down[name];
	if ( |nodes_down| == |Cluster::nodes| )
		terminate();
	}

event zeek_init()
	{
	schedule 0.2sec { check_log() };
	}
# @TEST-END-FILE

# @TEST-START-FILE node.zeek
@load ./common.zeek

event finish()
	{
	terminate();
	}
# @TEST-END-FILE

# @TEST-START-FILE worker-1.zeek
@load ./common.zeek

# The attempts: hold the trace until every other node is there, so that
# nothing this worker publishes is lost.
global up: set[string];

event zeek_init() &priority=100
	{
	suspend_processing();
	}

event Cluster::node_up(name: string, id: string)
	{
	add up[name];
	if ( |up| == |Cluster::nodes| - 1 )
		continue_processing();
	}

event finish()
	{
	terminate();
	}
# @TEST-END-FILE

# @TEST-START-FILE worker-2.zeek
@load ./common.zeek

# The callback: hold the trace until the callback target has arrived from
# the manager. This worker never sees an attempt itself.
event zeek_init() &priority=100
	{
	suspend_processing();
	}

event Log4j::log4j_add(ip: addr, p: port, cid: conn_id) &priority=-10
	{
	if ( Log4j::ip_port($ip=203.0.113.50, $p=1389/tcp) in Log4j::track_callback )
		continue_processing();
	}

event finish()
	{
	terminate();
	}
# @TEST-END-FILE

# @TEST-START-FILE check-log.sh
#!/bin/sh
# DONE once all nine notices are in, plus a grace period so that a duplicate would also land.
[ -f DONE ] && exit 0
[ -f notice.log ] || exit 0
if [ "$(grep -vc '^#' notice.log)" -ge 9 ]; then
	sleep 3
	echo "DONE" > DONE
fi
exit 0
# @TEST-END-FILE
