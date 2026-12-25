Fixed a race in the NAT lab: the relay now writes its URL and certificate whole, so a listener that read them while they were being written no longer failed with "Failed to parse relay URL".
