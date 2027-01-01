# RouterOS 7.15.3
/system identity
set name=MT-EDGE-01
/ip address
add address=203.0.113.30/30 interface=ether1-wan
add address=192.168.88.1/24 interface=bridge-lan
/ip service
set telnet disabled=no
set www disabled=no
/user
add name=admin group=full password="weakpassword123"
/ip firewall filter
add chain=forward in-interface=ether1-wan out-interface=bridge-lan action=accept comment="Any from WAN"
