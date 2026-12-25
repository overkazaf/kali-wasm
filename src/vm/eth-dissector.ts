import type {
  KernelClientInterface,
  NetPacket,
  PacketLayer,
  PacketLayerField,
  PacketProtocol,
} from '../types/os';

export type FrameDirection = 'tx' | 'rx';

const HEX_TABLE: string[] = Array.from({ length: 256 }, (_, i) =>
  i.toString(16).padStart(2, '0')
);

export function formatMac(bytes: Uint8Array, offset = 0): string {
  if (bytes.length < offset + 6) return '00:00:00:00:00:00';
  return (
    HEX_TABLE[bytes[offset]] +
    ':' +
    HEX_TABLE[bytes[offset + 1]] +
    ':' +
    HEX_TABLE[bytes[offset + 2]] +
    ':' +
    HEX_TABLE[bytes[offset + 3]] +
    ':' +
    HEX_TABLE[bytes[offset + 4]] +
    ':' +
    HEX_TABLE[bytes[offset + 5]]
  );
}

export function formatIpv4(bytes: Uint8Array, offset = 0): string {
  if (bytes.length < offset + 4) return '0.0.0.0';
  return `${bytes[offset]}.${bytes[offset + 1]}.${bytes[offset + 2]}.${bytes[offset + 3]}`;
}

function formatIpv6(bytes: Uint8Array, offset = 0): string {
  if (bytes.length < offset + 16) return '::';
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) {
    const val = (bytes[offset + i] << 8) | bytes[offset + i + 1];
    groups.push(val.toString(16));
  }
  return groups.join(':').replace(/(?:^|:)0(?::0)+(?::|$)/, '::');
}

function readU16BE(buf: Uint8Array, offset: number): number {
  return ((buf[offset] << 8) | buf[offset + 1]) >>> 0;
}

function readU32BE(buf: Uint8Array, offset: number): number {
  return (
    ((buf[offset] << 24) |
      (buf[offset + 1] << 16) |
      (buf[offset + 2] << 8) |
      buf[offset + 3]) >>>
    0
  );
}

function toHexBytesCapped(frame: Uint8Array, maxBytes = 256): string {
  const limit = Math.min(frame.length, maxBytes);
  const parts = new Array<string>(limit);
  for (let i = 0; i < limit; i++) {
    parts[i] = HEX_TABLE[frame[i]];
  }
  return parts.join(' ');
}

function extractAsciiPreview(payload: Uint8Array, maxLen = 120): string {
  const limit = Math.min(payload.length, maxLen);
  let out = '';
  for (let i = 0; i < limit; i++) {
    const b = payload[i];
    if (b >= 32 && b <= 126) {
      out += String.fromCharCode(b);
    } else if (b === 10 || b === 13 || b === 9) {
      out += ' ';
    } else {
      out += '.';
    }
  }
  return out.replace(/\s+/g, ' ').trim();
}

function extractAsciiRaw(payload: Uint8Array, maxLen = 512): string {
  const limit = Math.min(payload.length, maxLen);
  let out = '';
  for (let i = 0; i < limit; i++) {
    out += String.fromCharCode(payload[i]);
  }
  return out;
}

export function decodeDnsWireName(
  dnsPayload: Uint8Array,
  startOffset: number
): { name: string; nextOffset: number } {
  const labels: string[] = [];
  let offset = startOffset;
  let nextOffset = -1;
  let jumps = 0;

  while (offset < dnsPayload.length && jumps < 16) {
    const len = dnsPayload[offset];
    if (len === 0) {
      if (nextOffset === -1) {
        nextOffset = offset + 1;
      }
      break;
    }
    // Compression pointer (top two bits 11)
    if ((len & 0xc0) === 0xc0) {
      if (offset + 1 >= dnsPayload.length) {
        if (nextOffset === -1) nextOffset = dnsPayload.length;
        break;
      }
      if (nextOffset === -1) {
        nextOffset = offset + 2;
      }
      offset = ((len & 0x3f) << 8) | dnsPayload[offset + 1];
      jumps++;
      continue;
    }
    const labelLen = len & 0x3f;
    if (offset + 1 + labelLen > dnsPayload.length) {
      if (nextOffset === -1) nextOffset = dnsPayload.length;
      break;
    }
    let label = '';
    for (let i = 0; i < labelLen; i++) {
      const ch = dnsPayload[offset + 1 + i];
      label += ch >= 32 && ch <= 126 ? String.fromCharCode(ch) : '.';
    }
    labels.push(label);
    offset += 1 + labelLen;
  }

  if (nextOffset === -1) {
    nextOffset = Math.min(dnsPayload.length, offset + 1);
  }

  return {
    name: labels.length > 0 ? labels.join('.') : '<root>',
    nextOffset,
  };
}

function dnsQtypeName(qtype: number): string {
  switch (qtype) {
    case 1:
      return 'A';
    case 2:
      return 'NS';
    case 5:
      return 'CNAME';
    case 6:
      return 'SOA';
    case 12:
      return 'PTR';
    case 15:
      return 'MX';
    case 16:
      return 'TXT';
    case 28:
      return 'AAAA';
    case 33:
      return 'SRV';
    case 255:
      return 'ANY';
    default:
      return `TYPE${qtype}`;
  }
}

function formatTcpFlags(flags: number): string {
  const names: string[] = [];
  if (flags & 0x02) names.push('SYN');
  if (flags & 0x08) names.push('PSH');
  if (flags & 0x01) names.push('FIN');
  if (flags & 0x04) names.push('RST');
  if (flags & 0x20) names.push('URG');
  if (flags & 0x10) names.push('ACK');
  return names.length > 0 ? `[${names.join(', ')}]` : '[NONE]';
}

function classifyTcpProtocol(
  srcPort: number,
  dstPort: number,
  payload: Uint8Array
): { protocol: PacketProtocol; httpFirstLine?: string } {
  if (payload.length > 0) {
    const rawText = extractAsciiRaw(payload, 512);
    const upper = rawText.toUpperCase();
    let decodedUpper = upper;
    try {
      decodedUpper = decodeURIComponent(rawText.replace(/\+/g, ' ')).toUpperCase();
    } catch {
      // Raw bytes may contain non-URI sequences
    }

    const hasSqli =
      upper.includes('UNION SELECT') ||
      upper.includes("' OR ") ||
      decodedUpper.includes('UNION SELECT') ||
      decodedUpper.includes("' OR ");

    const isHttpPrefix =
      /^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT)\s+\S+/i.test(rawText) ||
      /^HTTP\/1\.[01]\s+\d{3}/i.test(rawText);

    if (hasSqli) {
      const firstLine = rawText.split(/\r?\n/, 1)[0]?.trim();
      return { protocol: 'SQLI', httpFirstLine: firstLine };
    }
    if (isHttpPrefix) {
      const firstLine = rawText.split(/\r?\n/, 1)[0]?.trim();
      return { protocol: 'HTTP', httpFirstLine: firstLine };
    }
  }

  if (srcPort === 22 || dstPort === 22) return { protocol: 'SSH' };
  if (srcPort === 6379 || dstPort === 6379) return { protocol: 'REDIS' };
  if (srcPort === 31337 || dstPort === 31337) return { protocol: 'VAULT' };
  if (srcPort === 445 || dstPort === 445) return { protocol: 'SMB' };
  return { protocol: 'TCP' };
}

function parseDhcpInfo(payload: Uint8Array): {
  msgType: string;
  yiaddr: string;
  xidHex: string;
} {
  if (payload.length < 240) {
    return { msgType: 'Packet', yiaddr: '0.0.0.0', xidHex: '0x00000000' };
  }
  const xid = readU32BE(payload, 4);
  const yiaddr = formatIpv4(payload, 16);
  const magic = readU32BE(payload, 236);
  let msgCode = 0;

  if (magic === 0x63825363) {
    let idx = 240;
    while (idx < payload.length) {
      const opt = payload[idx++];
      if (opt === 255) break;
      if (opt === 0) continue;
      if (idx >= payload.length) break;
      const len = payload[idx++];
      if (opt === 53 && len >= 1 && idx < payload.length) {
        msgCode = payload[idx];
        break;
      }
      idx += len;
    }
  }

  const names: Record<number, string> = {
    1: 'Discover',
    2: 'Offer',
    3: 'Request',
    4: 'Decline',
    5: 'ACK',
    6: 'NAK',
    7: 'Release',
    8: 'Inform',
  };

  return {
    msgType: names[msgCode] ?? (payload[0] === 1 ? 'Boot Request' : 'Boot Reply'),
    yiaddr,
    xidHex: `0x${xid.toString(16).padStart(8, '0')}`,
  };
}

export function dissectEthernetFrame(
  frame: Uint8Array,
  timestampSec: number,
  direction: FrameDirection = 'tx'
): Omit<NetPacket, 'id'> | null {
  if (frame.length < 14) return null;

  const dstMac = formatMac(frame, 0);
  const srcMac = formatMac(frame, 6);
  let etherType = readU16BE(frame, 12);
  let l3Offset = 14;

  // Optional 802.1Q VLAN tag
  if (etherType === 0x8100 && frame.length >= 18) {
    etherType = readU16BE(frame, 16);
    l3Offset = 18;
  }

  const etherTypeName =
    etherType === 0x0800
      ? 'IPv4'
      : etherType === 0x0806
        ? 'ARP'
        : etherType === 0x86dd
          ? 'IPv6'
          : 'Unknown';

  const hexBytes = toHexBytesCapped(frame, 256);

  const layers: PacketLayer[] = [
    {
      name: 'Frame',
      summary: `Frame (${frame.length} bytes on wire, ${frame.length * 8} bits) on interface eth0`,
      fields: [
        { label: 'Interface', value: 'eth0 (virtio-net)' },
        {
          label: 'Direction',
          value: direction === 'tx' ? 'Outbound (VM -> Switch)' : 'Inbound (Switch -> VM)',
        },
        { label: 'Frame Length', value: `${frame.length} bytes (${frame.length * 8} bits)` },
        { label: 'Captured Length', value: `${Math.min(frame.length, 256)} bytes` },
      ],
    },
    {
      name: 'Ethernet II',
      summary: `Ethernet II, Src: ${srcMac}, Dst: ${dstMac}`,
      fields: [
        { label: 'Destination', value: dstMac },
        { label: 'Source', value: srcMac },
        {
          label: 'Type',
          value: `${etherTypeName} (0x${etherType.toString(16).padStart(4, '0')})`,
        },
      ],
    },
  ];

  // 1. ARP (0x0806)
  if (etherType === 0x0806) {
    if (frame.length < l3Offset + 28) return null;
    const htype = readU16BE(frame, l3Offset);
    const ptype = readU16BE(frame, l3Offset + 2);
    const hlen = frame[l3Offset + 4];
    const plen = frame[l3Offset + 5];
    const oper = readU16BE(frame, l3Offset + 6);
    const sha = formatMac(frame, l3Offset + 8);
    const spa = formatIpv4(frame, l3Offset + 14);
    const tha = formatMac(frame, l3Offset + 18);
    const tpa = formatIpv4(frame, l3Offset + 24);

    const operStr = oper === 1 ? 'request' : oper === 2 ? 'reply' : `opcode ${oper}`;
    const info =
      oper === 1
        ? `Who has ${tpa}? Tell ${spa}`
        : oper === 2
          ? `${spa} is at ${sha}`
          : `ARP ${operStr}: ${spa} -> ${tpa}`;

    layers.push({
      name: 'Address Resolution Protocol',
      summary: `Address Resolution Protocol (${operStr})`,
      fields: [
        { label: 'Hardware type', value: `Ethernet (${htype})` },
        { label: 'Protocol type', value: `IPv4 (0x${ptype.toString(16).padStart(4, '0')})` },
        { label: 'Hardware size', value: String(hlen) },
        { label: 'Protocol size', value: String(plen) },
        { label: 'Opcode', value: `${operStr} (${oper})` },
        { label: 'Sender MAC address', value: sha },
        { label: 'Sender IP address', value: spa },
        { label: 'Target MAC address', value: tha },
        { label: 'Target IP address', value: tpa },
      ],
    });

    return {
      timestamp: timestampSec,
      srcIp: spa,
      dstIp: tpa,
      srcPort: 0,
      dstPort: 0,
      protocol: 'ARP',
      length: frame.length,
      info,
      hexBytes,
      layers,
    };
  }

  // 2. IPv4 (0x0800)
  if (etherType === 0x0800) {
    if (frame.length < l3Offset + 20) return null;
    const verIhl = frame[l3Offset];
    const version = verIhl >>> 4;
    const ihl = (verIhl & 0x0f) * 4;
    if (version !== 4 || ihl < 20 || frame.length < l3Offset + ihl) return null;

    const totalLength = readU16BE(frame, l3Offset + 2);
    const identification = readU16BE(frame, l3Offset + 4);
    const flagsFrag = readU16BE(frame, l3Offset + 6);
    const ttl = frame[l3Offset + 8];
    const ipProto = frame[l3Offset + 9];
    const hdrChecksum = readU16BE(frame, l3Offset + 10);
    const srcIp = formatIpv4(frame, l3Offset + 12);
    const dstIp = formatIpv4(frame, l3Offset + 16);

    const ipEnd = Math.min(
      frame.length,
      l3Offset + (totalLength >= ihl ? totalLength : frame.length - l3Offset)
    );
    const l4Offset = l3Offset + ihl;

    const protoName =
      ipProto === 1 ? 'ICMP' : ipProto === 6 ? 'TCP' : ipProto === 17 ? 'UDP' : `Proto-${ipProto}`;

    layers.push({
      name: 'Internet Protocol Version 4',
      summary: `Internet Protocol Version 4, Src: ${srcIp}, Dst: ${dstIp}`,
      fields: [
        { label: 'Version', value: '4' },
        { label: 'Header Length', value: `${ihl} bytes (${ihl / 4})` },
        { label: 'Total Length', value: String(totalLength) },
        {
          label: 'Identification',
          value: `0x${identification.toString(16).padStart(4, '0')} (${identification})`,
        },
        {
          label: 'Flags',
          value: flagsFrag & 0x4000 ? '0x4000, Don\'t fragment' : `0x${flagsFrag.toString(16).padStart(4, '0')}`,
        },
        { label: 'Time to Live', value: String(ttl) },
        { label: 'Protocol', value: `${protoName} (${ipProto})` },
        { label: 'Header Checksum', value: `0x${hdrChecksum.toString(16).padStart(4, '0')}` },
        { label: 'Source Address', value: srcIp },
        { label: 'Destination Address', value: dstIp },
      ],
    });

    // 2a. ICMP (1)
    if (ipProto === 1) {
      if (ipEnd < l4Offset + 4) return null;
      const icmpType = frame[l4Offset];
      const icmpCode = frame[l4Offset + 1];
      const icmpCsum = readU16BE(frame, l4Offset + 2);
      const id = ipEnd >= l4Offset + 6 ? readU16BE(frame, l4Offset + 4) : 0;
      const seq = ipEnd >= l4Offset + 8 ? readU16BE(frame, l4Offset + 6) : 0;
      const dataLen = Math.max(0, ipEnd - (l4Offset + 8));

      let info: string;
      let typeDesc: string;
      if (icmpType === 8) {
        typeDesc = '8 (Echo (ping) request)';
        info = `Echo (ping) request  id=0x${id.toString(16).padStart(4, '0')}, seq=${seq}, ttl=${ttl}`;
      } else if (icmpType === 0) {
        typeDesc = '0 (Echo (ping) reply)';
        info = `Echo (ping) reply    id=0x${id.toString(16).padStart(4, '0')}, seq=${seq}, ttl=${ttl}`;
      } else if (icmpType === 3) {
        typeDesc = '3 (Destination unreachable)';
        info = `Destination unreachable (code=${icmpCode})`;
      } else {
        typeDesc = `${icmpType}`;
        info = `ICMP type=${icmpType} code=${icmpCode}`;
      }

      const icmpFields: PacketLayerField[] = [
        { label: 'Type', value: typeDesc },
        { label: 'Code', value: String(icmpCode) },
        { label: 'Checksum', value: `0x${icmpCsum.toString(16).padStart(4, '0')}` },
      ];
      if (icmpType === 8 || icmpType === 0) {
        icmpFields.push(
          { label: 'Identifier', value: `0x${id.toString(16).padStart(4, '0')} (${id})` },
          { label: 'Sequence Number', value: String(seq) },
          { label: 'Data Length', value: `${dataLen} bytes` }
        );
      }

      layers.push({
        name: 'Internet Control Message Protocol',
        summary: `Internet Control Message Protocol (${icmpType === 8 ? 'Echo request' : icmpType === 0 ? 'Echo reply' : `Type ${icmpType}`})`,
        fields: icmpFields,
      });

      return {
        timestamp: timestampSec,
        srcIp,
        dstIp,
        srcPort: 0,
        dstPort: 0,
        protocol: 'ICMP',
        length: frame.length,
        info,
        hexBytes,
        layers,
      };
    }

    // 2b. TCP (6)
    if (ipProto === 6) {
      if (ipEnd < l4Offset + 20) return null;
      const srcPort = readU16BE(frame, l4Offset);
      const dstPort = readU16BE(frame, l4Offset + 2);
      const seq = readU32BE(frame, l4Offset + 4);
      const ack = readU32BE(frame, l4Offset + 8);
      const dataOff = Math.max(20, ((frame[l4Offset + 12] >>> 4) & 0x0f) * 4);
      const flags = frame[l4Offset + 13];
      const windowSize = readU16BE(frame, l4Offset + 14);
      const tcpCsum = readU16BE(frame, l4Offset + 16);
      const payloadOffset = Math.min(ipEnd, l4Offset + dataOff);
      const payload = frame.subarray(payloadOffset, ipEnd);

      const flagStr = formatTcpFlags(flags);
      const { protocol, httpFirstLine } = classifyTcpProtocol(srcPort, dstPort, payload);
      const preview = payload.length > 0 ? extractAsciiPreview(payload, 96) : '';

      layers.push({
        name: 'Transmission Control Protocol',
        summary: `Transmission Control Protocol, Src Port: ${srcPort}, Dst Port: ${dstPort}, Seq: ${seq}, Ack: ${ack}, Len: ${payload.length}`,
        fields: [
          { label: 'Source Port', value: String(srcPort) },
          { label: 'Destination Port', value: String(dstPort) },
          { label: 'Sequence Number (raw)', value: String(seq) },
          { label: 'Acknowledgment Number (raw)', value: String(ack) },
          { label: 'Header Length', value: `${dataOff} bytes` },
          { label: 'Flags', value: `0x${flags.toString(16).padStart(2, '0')} ${flagStr}` },
          { label: 'Window', value: String(windowSize) },
          { label: 'Checksum', value: `0x${tcpCsum.toString(16).padStart(4, '0')}` },
          { label: 'TCP Payload', value: `${payload.length} bytes` },
        ],
      });

      let info: string;
      if ((protocol === 'HTTP' || protocol === 'SQLI') && httpFirstLine) {
        info =
          protocol === 'SQLI'
            ? `[SQLi] ${httpFirstLine}`
            : httpFirstLine;
        layers.push({
          name: protocol === 'SQLI' ? 'Hypertext Transfer Protocol (SQLi Payload)' : 'Hypertext Transfer Protocol',
          summary: httpFirstLine,
          fields: [
            { label: 'Request/Status Line', value: httpFirstLine },
            { label: 'Payload Preview', value: preview || '<binary>' },
          ],
        });
      } else if (payload.length > 0 && preview) {
        info = `${srcPort} -> ${dstPort} ${flagStr} Len=${payload.length} "${preview}"`;
        layers.push({
          name: `${protocol} Application Data`,
          summary: `${protocol} Payload (${payload.length} bytes)`,
          fields: [
            { label: 'Protocol', value: protocol },
            { label: 'Length', value: `${payload.length} bytes` },
            { label: 'ASCII Preview', value: preview },
          ],
        });
      } else {
        info = `${srcPort} -> ${dstPort} ${flagStr} Seq=${seq} Ack=${ack} Win=${windowSize} Len=${payload.length}`;
      }

      return {
        timestamp: timestampSec,
        srcIp,
        dstIp,
        srcPort,
        dstPort,
        protocol,
        length: frame.length,
        info,
        hexBytes,
        layers,
      };
    }

    // 2c. UDP (17)
    if (ipProto === 17) {
      if (ipEnd < l4Offset + 8) return null;
      const srcPort = readU16BE(frame, l4Offset);
      const dstPort = readU16BE(frame, l4Offset + 2);
      const udpLen = readU16BE(frame, l4Offset + 4);
      const udpCsum = readU16BE(frame, l4Offset + 6);
      const payload = frame.subarray(l4Offset + 8, ipEnd);

      layers.push({
        name: 'User Datagram Protocol',
        summary: `User Datagram Protocol, Src Port: ${srcPort}, Dst Port: ${dstPort}`,
        fields: [
          { label: 'Source Port', value: String(srcPort) },
          { label: 'Destination Port', value: String(dstPort) },
          { label: 'Length', value: String(udpLen) },
          { label: 'Checksum', value: `0x${udpCsum.toString(16).padStart(4, '0')}` },
        ],
      });

      // DHCP (ports 67 / 68)
      if (srcPort === 67 || dstPort === 67 || srcPort === 68 || dstPort === 68) {
        const dhcp = parseDhcpInfo(payload);
        const info = `DHCP ${dhcp.msgType} - Transaction ID ${dhcp.xidHex}${
          dhcp.yiaddr !== '0.0.0.0' ? ` (Your IP: ${dhcp.yiaddr})` : ''
        }`;
        layers.push({
          name: 'Dynamic Host Configuration Protocol',
          summary: `Dynamic Host Configuration Protocol (${dhcp.msgType})`,
          fields: [
            { label: 'Message Type', value: dhcp.msgType },
            { label: 'Transaction ID', value: dhcp.xidHex },
            { label: 'Your (client) IP address', value: dhcp.yiaddr },
          ],
        });
        return {
          timestamp: timestampSec,
          srcIp,
          dstIp,
          srcPort,
          dstPort,
          protocol: 'DHCP',
          length: frame.length,
          info,
          hexBytes,
          layers,
        };
      }

      // DNS (port 53)
      if (srcPort === 53 || dstPort === 53) {
        let info = `DNS ${srcPort} -> ${dstPort} Len=${payload.length}`;
        if (payload.length >= 12) {
          const txid = readU16BE(payload, 0);
          const dnsFlags = readU16BE(payload, 2);
          const isResponse = (dnsFlags & 0x8000) !== 0;
          const rcode = dnsFlags & 0x000f;
          const qdCount = readU16BE(payload, 4);
          const anCount = readU16BE(payload, 6);

          let qname = '<unknown>';
          let qtypeStr = 'A';
          let cursor = 12;
          if (qdCount > 0 && cursor < payload.length) {
            const decoded = decodeDnsWireName(payload, cursor);
            qname = decoded.name;
            cursor = decoded.nextOffset;
            if (cursor + 4 <= payload.length) {
              const qtype = readU16BE(payload, cursor);
              qtypeStr = dnsQtypeName(qtype);
              cursor += 4;
            }
          }

          const answerSummaries: string[] = [];
          if (isResponse && anCount > 0) {
            for (let a = 0; a < Math.min(anCount, 4) && cursor < payload.length; a++) {
              const ansName = decodeDnsWireName(payload, cursor);
              cursor = ansName.nextOffset;
              if (cursor + 10 > payload.length) break;
              const atype = readU16BE(payload, cursor);
              const rdlen = readU16BE(payload, cursor + 8);
              cursor += 10;
              if (cursor + rdlen > payload.length) break;
              if (atype === 1 && rdlen === 4) {
                answerSummaries.push(`A ${formatIpv4(payload, cursor)}`);
              } else if (atype === 28 && rdlen === 16) {
                answerSummaries.push(`AAAA ${formatIpv6(payload, cursor)}`);
              } else if (atype === 5 || atype === 12) {
                const target = decodeDnsWireName(payload, cursor).name;
                answerSummaries.push(`${dnsQtypeName(atype)} ${target}`);
              }
              cursor += rdlen;
            }
          }

          const txHex = `0x${txid.toString(16).padStart(4, '0')}`;
          if (isResponse) {
            const rcodeNote = rcode === 3 ? ' NXDOMAIN' : rcode !== 0 ? ` RCODE=${rcode}` : '';
            const ansSuffix = answerSummaries.length > 0 ? ` ${answerSummaries.join(', ')}` : '';
            info = `Standard query response ${txHex}${rcodeNote} ${qtypeStr} ${qname}${ansSuffix}`;
          } else {
            info = `Standard query ${txHex} ${qtypeStr} ${qname}`;
          }

          layers.push({
            name: 'Domain Name System',
            summary: `Domain Name System (${isResponse ? 'response' : 'query'})`,
            fields: [
              { label: 'Transaction ID', value: txHex },
              { label: 'Flags', value: `0x${dnsFlags.toString(16).padStart(4, '0')}` },
              { label: 'Questions', value: String(qdCount) },
              { label: 'Answer RRs', value: String(anCount) },
              { label: 'Query Name', value: qname },
              { label: 'Query Type', value: qtypeStr },
              ...(answerSummaries.length > 0
                ? [{ label: 'Answers', value: answerSummaries.join(', ') }]
                : []),
            ],
          });
        }

        return {
          timestamp: timestampSec,
          srcIp,
          dstIp,
          srcPort,
          dstPort,
          protocol: 'DNS',
          length: frame.length,
          info,
          hexBytes,
          layers,
        };
      }

      const preview = payload.length > 0 ? extractAsciiPreview(payload, 80) : '';
      return {
        timestamp: timestampSec,
        srcIp,
        dstIp,
        srcPort,
        dstPort,
        protocol: 'UDP',
        length: frame.length,
        info: `${srcPort} -> ${dstPort} Len=${payload.length}${preview ? ` "${preview}"` : ''}`,
        hexBytes,
        layers,
      };
    }

    return {
      timestamp: timestampSec,
      srcIp,
      dstIp,
      srcPort: 0,
      dstPort: 0,
      protocol: 'TCP',
      length: frame.length,
      info: `IPv4 Protocol ${ipProto} (${frame.length} bytes)`,
      hexBytes,
      layers,
    };
  }

  // 3. IPv6 (0x86DD)
  if (etherType === 0x86dd && frame.length >= l3Offset + 40) {
    const payloadLen = readU16BE(frame, l3Offset + 4);
    const nextHeader = frame[l3Offset + 6];
    const hopLimit = frame[l3Offset + 7];
    const srcIp = formatIpv6(frame, l3Offset + 8);
    const dstIp = formatIpv6(frame, l3Offset + 24);
    const protocol: PacketProtocol =
      nextHeader === 58 ? 'ICMP' : nextHeader === 17 ? 'UDP' : 'TCP';

    let info = `IPv6 NextHeader=${nextHeader} Len=${payloadLen}`;
    if (nextHeader === 58 && frame.length >= l3Offset + 42) {
      const icmp6Type = frame[l3Offset + 40];
      const names: Record<number, string> = {
        128: 'Echo (ping) request',
        129: 'Echo (ping) reply',
        133: 'Router Solicitation',
        134: 'Router Advertisement',
        135: 'Neighbor Solicitation',
        136: 'Neighbor Advertisement',
      };
      info = `ICMPv6 ${names[icmp6Type] ?? `Type ${icmp6Type}`}`;
    }

    layers.push({
      name: 'Internet Protocol Version 6',
      summary: `Internet Protocol Version 6, Src: ${srcIp}, Dst: ${dstIp}`,
      fields: [
        { label: 'Version', value: '6' },
        { label: 'Payload Length', value: String(payloadLen) },
        { label: 'Next Header', value: String(nextHeader) },
        { label: 'Hop Limit', value: String(hopLimit) },
        { label: 'Source Address', value: srcIp },
        { label: 'Destination Address', value: dstIp },
      ],
    });

    return {
      timestamp: timestampSec,
      srcIp,
      dstIp,
      srcPort: 0,
      dstPort: 0,
      protocol,
      length: frame.length,
      info,
      hexBytes,
      layers,
    };
  }

  return null;
}

export class EthDissector {
  private readonly kernel: KernelClientInterface;
  private readonly bootTimeMs: number;
  private lastTimestampSec = 0;
  private rateWindowStartMs = 0;
  private rateWindowCount = 0;
  private bulkDataCounter = 0;

  constructor(kernel: KernelClientInterface) {
    this.kernel = kernel;
    this.bootTimeMs = typeof performance !== 'undefined' ? performance.now() : Date.now();
  }

  private nextTimestampSec(): number {
    const nowMs = typeof performance !== 'undefined' ? performance.now() : Date.now();
    let sec = Math.max(0.000001, (nowMs - this.bootTimeMs) / 1000);
    if (sec <= this.lastTimestampSec) {
      sec = this.lastTimestampSec + 0.000005;
    }
    let rounded = Math.round(sec * 1_000_000) / 1_000_000;
    // Keep fractional part non-integer so KaliShark relative-time formatter stays in seconds mode
    if (Number.isInteger(rounded)) {
      rounded += 0.000001;
    }
    this.lastTimestampSec = rounded;
    return rounded;
  }

  private shouldSampleFrame(frame: Uint8Array): boolean {
    const nowMs = typeof performance !== 'undefined' ? performance.now() : Date.now();
    if (nowMs - this.rateWindowStartMs >= 1000) {
      this.rateWindowStartMs = nowMs;
      this.rateWindowCount = 0;
      this.bulkDataCounter = 0;
    }

    // Below 60 pkt/sec, always capture 100% of frames
    if (this.rateWindowCount < 60) {
      this.rateWindowCount++;
      return true;
    }

    if (frame.length < 14) return false;
    const etherType = readU16BE(frame, 12);

    // Always capture ARP
    if (etherType === 0x0806) {
      this.rateWindowCount++;
      return true;
    }

    if (etherType === 0x0800 && frame.length >= 34) {
      const ihl = (frame[14] & 0x0f) * 4;
      const ipProto = frame[23];
      const totalLen = readU16BE(frame, 16);

      // Always capture ICMP
      if (ipProto === 1) {
        this.rateWindowCount++;
        return true;
      }

      // Always capture DNS and DHCP over UDP
      if (ipProto === 17 && frame.length >= 14 + ihl + 8) {
        const sport = readU16BE(frame, 14 + ihl);
        const dport = readU16BE(frame, 14 + ihl + 2);
        if (sport === 53 || dport === 53 || sport === 67 || dport === 67 || sport === 68 || dport === 68) {
          this.rateWindowCount++;
          return true;
        }
      }

      // TCP smart sampling under high-rate bursts (> 60 pkt/sec)
      if (ipProto === 6 && frame.length >= 14 + ihl + 20) {
        const l4 = 14 + ihl;
        const dataOff = ((frame[l4 + 12] >>> 4) & 0x0f) * 4;
        const flags = frame[l4 + 13];
        const payloadLen = Math.max(0, totalLen - ihl - dataOff);

        // Always capture SYN, FIN, RST control packets
        if ((flags & (0x02 | 0x01 | 0x04)) !== 0) {
          this.rateWindowCount++;
          return true;
        }

        // Skip pure empty ACKs during >60 pkt/sec bulk transfers
        if (payloadLen === 0 && flags === 0x10) {
          return false;
        }

        // Capture application data packets up to 160 pkt/sec, then sample 1-in-8 for multi-MB streams
        if (payloadLen > 0) {
          this.bulkDataCounter++;
          if (this.rateWindowCount < 160 || this.bulkDataCounter % 8 === 1) {
            this.rateWindowCount++;
            return true;
          }
          return false;
        }
      }
    }

    if (this.rateWindowCount < 120) {
      this.rateWindowCount++;
      return true;
    }
    return false;
  }

  dissectAndInject(frame: Uint8Array, direction: FrameDirection = 'tx'): NetPacket | null {
    if (!this.shouldSampleFrame(frame)) {
      return null;
    }
    const pkt = dissectEthernetFrame(frame, this.nextTimestampSec(), direction);
    if (!pkt) return null;
    return this.kernel.injectPacket(pkt);
  }
}
