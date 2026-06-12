package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	pcapGlobalHeaderLen = 24
	pcapRecordHeaderLen = 16
	sllV1HeaderLen      = 16
)

var (
	errUsage = errors.New("usage error")
)

func main() {
	if err := run(); err != nil {
		if errors.Is(err, errUsage) {
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	args := os.Args[1:]
	if len(args) != 1 {
		printUsage()
		return errUsage
	}
	inPath := args[0]
	outPath := fixedPath(inPath)

	in, err := os.Open(inPath)
	if err != nil {
		return fmt.Errorf("open input: %w", err)
	}
	defer in.Close()

	if inPath == outPath {
		return fmt.Errorf("input and output path must be different")
	}

	out, err := os.Create(outPath)
	if err != nil {
		return fmt.Errorf("create output: %w", err)
	}
	defer func() {
		_ = out.Close()
	}()

	order, err := copyGlobalHeader(in, out)
	if err != nil {
		return err
	}

	fixed, total, err := processRecords(in, out, order)
	if err != nil {
		return err
	}

	if err := out.Close(); err != nil {
		return fmt.Errorf("close output: %w", err)
	}

	fmt.Printf("Processed %d packets, fixed %d TCP headers.\n", total, fixed)
	fmt.Printf("Wrote %s\n", outPath)
	return nil
}

func printUsage() {
	fmt.Fprintf(os.Stderr, "fix-twilio-sip-pcap fixes malformed TCP header length in Linux SLLv1 IPv4/TCP packets.\n\n")
	fmt.Fprintf(os.Stderr, "Usage:\n")
	fmt.Fprintf(os.Stderr, "  fix-twilio-sip-pcap input.pcap\n")
}

func fixedPath(inPath string) string {
	ext := filepath.Ext(inPath)
	base := strings.TrimSuffix(inPath, ext)
	if ext == "" {
		return base + "-fixed"
	}
	return base + "-fixed" + ext
}

func copyGlobalHeader(in io.Reader, out io.Writer) (binary.ByteOrder, error) {
	hdr := make([]byte, pcapGlobalHeaderLen)
	if _, err := io.ReadFull(in, hdr); err != nil {
		return nil, fmt.Errorf("read global header: %w", err)
	}

	order, err := byteOrderFromMagic(hdr[:4])
	if err != nil {
		return nil, err
	}

	if _, err := out.Write(hdr); err != nil {
		return nil, fmt.Errorf("write global header: %w", err)
	}

	return order, nil
}

func byteOrderFromMagic(magic []byte) (binary.ByteOrder, error) {
	if len(magic) != 4 {
		return nil, fmt.Errorf("invalid pcap magic length: %d", len(magic))
	}

	switch {
	case magic[0] == 0xd4 && magic[1] == 0xc3 && magic[2] == 0xb2 && magic[3] == 0xa1:
		return binary.LittleEndian, nil
	case magic[0] == 0xa1 && magic[1] == 0xb2 && magic[2] == 0xc3 && magic[3] == 0xd4:
		return binary.BigEndian, nil
	case magic[0] == 0x4d && magic[1] == 0x3c && magic[2] == 0xb2 && magic[3] == 0xa1:
		return binary.LittleEndian, nil
	case magic[0] == 0xa1 && magic[1] == 0xb2 && magic[2] == 0x3c && magic[3] == 0x4d:
		return binary.BigEndian, nil
	default:
		return nil, fmt.Errorf("unsupported pcap magic: % x", magic)
	}
}

func processRecords(in io.Reader, out io.Writer, order binary.ByteOrder) (fixed int, total int, _ error) {
	recHdr := make([]byte, pcapRecordHeaderLen)

	for {
		_, err := io.ReadFull(in, recHdr)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return fixed, total, nil
			}
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return 0, 0, fmt.Errorf("truncated record header after %d packets", total)
			}
			return 0, 0, fmt.Errorf("read record header: %w", err)
		}

		inclLen := order.Uint32(recHdr[8:12])
		pkt := make([]byte, inclLen)
		if _, err := io.ReadFull(in, pkt); err != nil {
			return 0, 0, fmt.Errorf("read packet %d payload: %w", total+1, err)
		}

		total++
		if fixPacket(pkt) {
			fixed++
		}

		if _, err := out.Write(recHdr); err != nil {
			return 0, 0, fmt.Errorf("write record header: %w", err)
		}
		if _, err := out.Write(pkt); err != nil {
			return 0, 0, fmt.Errorf("write packet payload: %w", err)
		}
	}
}

func fixPacket(pkt []byte) bool {
	if len(pkt) < sllV1HeaderLen+20 {
		return false
	}

	if binary.BigEndian.Uint16(pkt[14:16]) != 0x0800 {
		return false
	}

	ipOff := sllV1HeaderLen
	verIHL := pkt[ipOff]
	if verIHL>>4 != 4 {
		return false
	}

	ihl := int(verIHL&0x0f) * 4
	if ihl < 20 || len(pkt) < ipOff+ihl {
		return false
	}

	totalLen := int(binary.BigEndian.Uint16(pkt[ipOff+2 : ipOff+4]))
	if totalLen < ihl+20 || len(pkt) < ipOff+totalLen {
		return false
	}

	if pkt[ipOff+9] != 6 {
		return false
	}

	tcpOff := ipOff + ihl
	tcpEnd := ipOff + totalLen
	if tcpEnd < tcpOff+20 {
		return false
	}

	orig := pkt[tcpOff+12]
	pkt[tcpOff+12] = (5 << 4) | (orig & 0x0f)

	for i := 16; i < 18; i++ {
		pkt[tcpOff+i] = 0
	}

	tcpSegment := pkt[tcpOff:tcpEnd]
	checksum := tcpChecksum(pkt[ipOff+12:ipOff+16], pkt[ipOff+16:ipOff+20], tcpSegment)
	binary.BigEndian.PutUint16(pkt[tcpOff+16:tcpOff+18], checksum)

	return true
}

func tcpChecksum(srcIP, dstIP, segment []byte) uint16 {
	pseudoLen := 12 + len(segment)
	pseudo := make([]byte, pseudoLen)
	copy(pseudo[0:4], srcIP)
	copy(pseudo[4:8], dstIP)
	pseudo[8] = 0
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(segment)))
	copy(pseudo[12:], segment)

	return internetChecksum(pseudo)
}

func internetChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}

	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}

	return ^uint16(sum)
}
