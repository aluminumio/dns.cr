require "./spec_helper"

# A loopback server that answers TXT like a server whose answer does not fit in
# 512 bytes: over UDP the reply has the truncated flag and no answers, over TCP
# it has every record. With `tcp: false` nothing listens for TCP.
class TruncatingDNSServer
  getter udp : UDPSocket
  getter tcp : TCPServer?
  getter udp_queries = 0
  getter tcp_queries = 0

  def initialize(@records : Array(String), @ttl : UInt32 = 300_u32, tcp : Bool = true)
    @udp = UDPSocket.new
    @udp.bind "127.0.0.1", 0
    @tcp = TCPServer.new("127.0.0.1", @udp.local_address.port) if tcp
    spawn { serve_udp }
    spawn { serve_tcp }
  end

  def address : DNS::Address::UDP
    DNS::Address::UDP.new ipAddress: udp.local_address, timeout: DNS::TimeOut.new(read: 200.milliseconds, write: 1.second, connect: 1.second)
  end

  def close
    udp.close rescue nil
    tcp.try &.close rescue nil
  end

  private def serve_udp
    buffer = Bytes.new 512
    loop do
      length, client = udp.receive buffer
      @udp_queries += 1
      udp.send reply_for(buffer[0, length], truncated: true), to: client
    end
  rescue IO::Error
  end

  private def serve_tcp
    return unless server = tcp
    while client = server.accept?
      length = client.read_bytes UInt16, IO::ByteFormat::BigEndian
      query = Bytes.new length
      client.read_fully query
      @tcp_queries += 1
      reply = reply_for query, truncated: false
      client.write_bytes reply.size.to_u16, IO::ByteFormat::BigEndian
      client.write reply
      client.close
    end
  end

  private def reply_for(query : Bytes, truncated : Bool) : Bytes
    io = IO::Memory.new
    io.write query[0, 2]                                                            # transaction id
    io.write_bytes (truncated ? 0x8380_u16 : 0x8180_u16), IO::ByteFormat::BigEndian # QR, (TC,) RD, RA
    io.write_bytes 1_u16, IO::ByteFormat::BigEndian                                 # QDCOUNT
    io.write_bytes (truncated ? 0_u16 : @records.size.to_u16), IO::ByteFormat::BigEndian
    io.write_bytes 0_u32, IO::ByteFormat::BigEndian # NSCOUNT, ARCOUNT
    io.write query[12, query.size - 12]             # question, as asked
    @records.each { |txt| write_txt io, txt } unless truncated
    io.to_slice
  end

  private def write_txt(io : IO, txt : String)
    io.write_bytes 0xC00C_u16, IO::ByteFormat::BigEndian # name: pointer to the question
    io.write_bytes 16_u16, IO::ByteFormat::BigEndian     # TXT
    io.write_bytes 1_u16, IO::ByteFormat::BigEndian      # IN
    io.write_bytes @ttl, IO::ByteFormat::BigEndian
    io.write_bytes (txt.bytesize + 1).to_u16, IO::ByteFormat::BigEndian
    io.write_byte txt.bytesize.to_u8
    io.write txt.to_slice
  end
end

private def resolve_txt(resolver : DNS::Resolver, host : String = "example.test")
  ask = DNS::Packet.create_query_packet protocol_type: DNS::ProtocolType::UDP, name: host, record_type: DNS::Packet::RecordFlag::TXT
  resolver.resolve_with_rcode host: host, record_type: DNS::Packet::RecordFlag::TXT, ask_packet: ask
end

private def txt_resolver(server : TruncatingDNSServer, concurrent : Bool = true) : DNS::Resolver
  options = DNS::Options.new
  options.addrinfo.concurrentQuery = concurrent
  DNS::Resolver.new dnsServers: Set{server.address.as(DNS::Address)}, options: options
end

private def txt_of(packets : Array(DNS::Packet)) : Array(String)
  packets.flat_map(&.answers.to_a).map(&.as(DNS::Records::TXT).txt)
end

describe "DNS::Resolver with a truncated UDP reply" do
  [true, false].each do |concurrent|
    context concurrent ? "concurrent query" : "regular query" do
      it "asks the same server again over TCP and gives its answer (RFC 7766)" do
        records = ["v=spf1 -all", "forward-email=a:b@example.org"]
        server = TruncatingDNSServer.new records
        _, packets, rcode = resolve_txt txt_resolver(server, concurrent)
        server.close

        rcode.should eq DNS::Packet::ErrorFlag::NoError
        txt_of(packets).sort.should eq records.sort
        server.tcp_queries.should eq 1
      end
    end
  end

  it "reads a TCP answer larger than 4096 bytes whole" do
    records = (1..40).map { |i| "k#{i}=" + "x" * 200 }
    server = TruncatingDNSServer.new records
    _, packets, _ = resolve_txt txt_resolver(server)
    server.close

    txt_of(packets).size.should eq 40
  end

  it "gives no reply, and caches nothing, when TCP also fails" do
    server = TruncatingDNSServer.new ["v=spf1 -all"], tcp: false
    resolver = txt_resolver server
    _, packets, rcode = resolve_txt resolver
    server.close

    rcode.should be_nil
    packets.should be_empty
    resolver.packetCaching.get?(host: "example.test", record_type: DNS::Packet::RecordFlag::TXT).should be_nil
  end
end

describe "DNS::Caching::Packet" do
  it "serves an entry until its smallest TTL, then asks again" do
    server = TruncatingDNSServer.new ["v=spf1 -all"], ttl: 0_u32
    resolver = txt_resolver server
    resolve_txt resolver
    fetch_type, _, _ = resolve_txt resolver
    server.close

    fetch_type.should eq DNS::FetchType::Remote
    server.tcp_queries.should eq 2
  end

  it "does not cache a truncated reply" do
    reply = DNS::Packet.new arType: DNS::Packet::ARType::Reply, protocolType: DNS::ProtocolType::UDP
    reply.truncatedType = DNS::Packet::TruncatedFlag::True
    reply.answers << DNS::Records::TXT.new(name: "example.test", classType: DNS::Packet::ClassFlag::Internet, ttl: 300.seconds, txt: "v=spf1 -all")
    caching = DNS::Caching::Packet.new
    caching.set host: "example.test", record_type: DNS::Packet::RecordFlag::TXT, packets: [reply]

    caching.get?(host: "example.test", record_type: DNS::Packet::RecordFlag::TXT).should be_nil
  end
end
