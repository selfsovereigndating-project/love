Fixed the mailbox loopback test failing on CI (#410): its endpoints now bind to IPv4 loopback alone, so that the CI machine's other interfaces give no paths or DHT contact addresses off loopback.
