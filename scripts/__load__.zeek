@load ./base.zeek
@load ./cluster.zeek
@load ./CVE-2021-44228.zeek
@load ./build_intel.zeek
@load ./log4j-http-posts.zeek

# Site settings, when a site file sits next to this one. Not part of the package.
@if ( file_size(fmt("%s/site.zeek", @DIR)) >= 0 )
@load ./site.zeek
@endif
