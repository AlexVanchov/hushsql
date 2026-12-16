package main

import (
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	cfg := flag.String("config", "hushsql.yaml", "path to config file")
	flag.Parse()
	ln, err := net.Listen("tcp", ":3306")
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("placeholder listening on :3306 (config %s)", *cfg)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	<-sig
	ln.Close()
}
