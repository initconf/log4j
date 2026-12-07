@load frameworks/intel/seen
@load frameworks/intel/do_notice

module Log4j;

# At most one CallBackIP notice per originator per minute, cluster-wide.
# This used to be a per-originator set synced with &backend=Broker::MEMORY
# (deprecated in Zeek 9.0, removed in 9.1). build_intel runs on workers, so
# the dedup is now done by the Notice framework's suppression, which is
# already cluster-wide: identifier = originator, suppress_for = 1 min.
const callbackip_suppress_for = 1 min &redef;

export {
		redef enum Notice::Type += {
			## An exploit string named this address as its callback target.
			CallBackIP,
			## A connection to a callback address and port named in an earlier exploit string.
			CallBack,
		} ;
}

event Log4j::build_intel (cid: conn_id, payload: PayloadParts)
{

    local a_item: Intel::Item ;

    # A domain that was not resolved comes with the address 0.0.0.0.
    local have_host = payload$host != 0.0.0.0;

    # 1. Intel::ADDR - malware callback IPs
    if (have_host)
    {
		a_item = [$indicator=fmt("%s", payload$host),
					$indicator_type = Intel::ADDR,
					$meta = [$source = "log4jScript", $desc="Scanning IP Address"] ];

		Intel::insert(a_item);

		NOTICE([$note=CallBackIP, $id=cid, $src=payload$host,
			$msg=fmt("Callback IP [%s] seen from host %s with payload of [%s]", payload$host,  cid$orig_h, payload),
			$identifier=cat(cid$orig_h), $suppress_for=callbackip_suppress_for]);
    }

    # 2. Intel::URL - sensitive_URL
    a_item = [$indicator=fmt("%s", payload$uri), $indicator_type = Intel::URL,
                $meta = [$source = "log4jScript", $desc="URL of log4j callback"] ];

    Intel::insert(a_item);

    # 3 Intel::DOMAIN : If the callback target is a domain name
    if ( payload$domain != "" )
    {
    a_item = [$indicator=payload$domain, $indicator_type =
            Intel::DOMAIN, $meta = [$source = "log4jScript", $desc="DOMAIN of log4j callback"] ];

    Intel::insert(a_item);

    }

    # 4. Watch callback IP+port
    if ( ! have_host )
        return;

    local a: ip_port = [$ip=payload$host, $p=payload$port_] ;

    if (a !in track_callback)
    {
        track_callback[a]=cid;
        @if (( Cluster::is_enabled() && Cluster::local_node_type() != Cluster::MANAGER )|| ! Cluster::is_enabled() )
            Cluster::publish(Cluster::manager_topic, Log4j::log4j_new, payload$host, payload$port_, cid);
        @endif
    }

}
