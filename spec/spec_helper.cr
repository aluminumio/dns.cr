require "spec"
require "../src/dns"

# Where the question of a one-question ask ends, so a stub server echoes it
# without the OPT record that follows it.
def question_end(ask : Bytes) : Int32
  i = 12
  until ask[i].zero?
    i += ask[i].to_i32 + 1
  end
  i + 5 # root label, QTYPE, QCLASS
end
