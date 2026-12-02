package plain

import (
	"context"
	"errors"
	"log"
	"math/rand"
	"net"
	"syscall"
	"time"
	
	"golang.org/x/sys/unix"
)

type RouteOps interface {
	ThrowRouteAdd( logPrefix string, dst *net.IPNet ) ( err error )
	ThrowRouteDel( logPrefix string, dst *net.IPNet ) ( err error )
}

type Config struct {
	Servers		[]string		`yaml:"servers,omitempty" json:"servers,omitempty"`				// DNS server IP addresses
}

type Resolver struct {
	*Config
	dialer		*net.Dialer
	mark		int
	routeOps	RouteOps
}

func New( config *Config ) *Resolver { if config == nil { config = &Config{} }; return &Resolver{ Config: config } }
func (d *Resolver) SetRouteOps(routeOps RouteOps) { d.routeOps = routeOps }
func (d *Resolver) SetMark(mark int) { d.mark = mark }

func (d *Resolver) Init() ( err error ) {
	for _, server := range d.Servers {
		if _, addrErr := net.ResolveUDPAddr("udp", server); addrErr != nil { log.Println( "Init: Bad DNS server endpoint", server ); return addrErr }
	}
	d.dialer = &net.Dialer{																		// Use a custom dialer to set the socket mark on sockets when those are configured
		Control: func( network, address string, rawConn syscall.RawConn ) ( err error ) {
			if d.mark == 0 { return }
			_ = rawConn.Control( func( fd uintptr ) {
				if err = syscall.SetsockoptInt( int(fd), unix.SOL_SOCKET, unix.SO_MARK, d.mark ); err != nil { log.Println( "Dial: [ERR] Set mark failed:", err ) }
			})
			return
		},
	}
	log.Println( "Init: Using", len( d.Config.Servers ), "DNS servers")
	return
}

func ( d *Resolver ) Resolve( ctx context.Context, name string ) ( ips []net.IP, err error ) {
	defer func() { if err != nil { log.Println( "DNS1: [ERR]", name, "lookup failed:", err ) } }()
	
	endpoint, ip , mask := "", net.IP(nil), net.IPMask(nil)
	resolver := &net.Resolver{ PreferGo: true, Dial: func(ctx context.Context, network string, addr string) (net.Conn, error) {
		if len( d.Config.Servers ) == 0 { endpoint = addr } else { endpoint = d.Config.Servers[ rand.Intn( len(d.Config.Servers) ) ] }			// System or a random DNS server from configuration
		if d.routeOps != nil {																													// Add a throw route when required
			host, _, err := net.SplitHostPort(endpoint)
			if err != nil { return nil, err }
			if ip = net.ParseIP(host); ip == nil { return nil, errors.New( "bad IP address: " + host ) }
			mask = net.CIDRMask(128,128)
			if ip4 := ip.To4(); ip4 != nil { ip, mask = ip4, net.CIDRMask(32,32) }
			if err = d.routeOps.ThrowRouteAdd( "Resolve " + endpoint, &net.IPNet{ IP: ip, Mask: mask } ); err != nil { return nil, err }
		}
		return d.dialer.DialContext( ctx, network, endpoint ) } }
	
	dnsCtx, cancel := context.WithTimeout( ctx, time.Second * 5 )
	defer cancel()
	addrs, err := resolver.LookupIPAddr( dnsCtx, name )
	if err != nil { return }
	for _, addr := range addrs { if addr.IP == nil { continue }; ips = append( ips, addr.IP ) }
	
	if d.routeOps != nil { err = d.routeOps.ThrowRouteDel( "Resolve " + endpoint, &net.IPNet{ IP: ip, Mask: mask } ) }							// Remove the throw route when required
	log.Println( "DNS1:", endpoint, "resolved", name, "to", ips )
	return
}