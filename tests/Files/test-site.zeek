# The test network: 10.1.0.0/24 is local, everything else is not.
redef Site::private_address_space_is_local = F;
redef Site::local_nets += { 10.1.0.0/24 };

# The tests must not pick up option values from configuration files of the
# machine they run on.
redef Config::config_files = set();
