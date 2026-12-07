module DNS::Caching
  class Packet
    getter capacity : Int32
    getter answerStrictlySafe : Bool
    getter entries : Hash(String, Entry)
    getter mutex : Mutex

    def initialize(@capacity : Int32 = 512_i32, @answerStrictlySafe : Bool = true)
      @entries = Hash(String, Entry).new
      @mutex = Mutex.new :unchecked
    end

    def size
      @mutex.synchronize { entries.size.dup }
    end

    def full?
      capacity <= self.size
    end

    def clear
      @mutex.synchronize { entries.clear }
    end

    def get?(host : String, record_type : DNS::Packet::RecordFlag) : Array(DNS::Packet)?
      @mutex.synchronize do
        return unless entry = entries[host]?

        {% begin %}
          case record_type
            {% for available_type in AvailableRecordFlags %}
          when .{{available_type.downcase.id}}?
            return if entry.{{available_type.downcase.id}}.empty?
            return if entry.{{available_type.downcase.id}}ExpiresAt <= Time.local

            packets = [] of DNS::Packet
            entry.{{available_type.downcase.id}}.each { |packet| packets << packet }
            packets
            {% end %}
          end
        {% end %}
      end
    end

    def set(host : String, record_type : DNS::Packet::RecordFlag, packet : DNS::Packet)
      packet_set = Set(DNS::Packet).new
      packet_set << packet

      set host: host, record_type: record_type, packets: packet_set
    end

    def set(host : String, record_type : DNS::Packet::RecordFlag, packets : Array(DNS::Packet))
      return if packets.empty?
      set host: host, record_type: record_type, packets: packets.to_set
    end

    # An entry expires at its smallest record TTL (answer, or authority for an empty answer).
    # A truncated reply, or one with no TTL to expire by, is not cached.
    def set(host : String, record_type : DNS::Packet::RecordFlag, packets : Set(DNS::Packet))
      return if packets.empty?
      return if packets.any? &.truncatedType?.try &.true?
      return unless ttl = Packet.smallest_ttl packets
      @mutex.synchronize { entries.shift } if full?

      @mutex.synchronize do
        entry = entries[host]? || Entry.new

        {% begin %}
          case record_type
            {% for available_type in AvailableRecordFlags %}
          when .{{available_type.downcase.id}}?
            entry.{{available_type.downcase.id}} = packets
            entry.{{available_type.downcase.id}}ExpiresAt = Time.local + ttl
            {% end %}
          end
        {% end %}

        entries[host] = entry
      end
    end

    def self.smallest_ttl(packets : Set(DNS::Packet)) : Time::Span?
      records = packets.flat_map { |packet| packet.answers.empty? ? packet.authority.to_a : packet.answers.to_a }
      records.compact_map { |record| record.ttl if record.responds_to? :ttl }.min?
    end

    struct Entry
      getter createdAt : Time

      def initialize
        @createdAt = Time.local
      end

      {% for record_type in AvailableRecordFlags %}
      def {{record_type.downcase.id}}=(value : Set(DNS::Packet))
        @{{record_type.downcase.id}} = value
      end

      def {{record_type.downcase.id}} : Set(DNS::Packet)
        @{{record_type.downcase.id}} ||= Set(DNS::Packet).new
      end

      property {{record_type.downcase.id}}ExpiresAt : Time = Time::UNIX_EPOCH
      {% end %}
    end
  end
end
