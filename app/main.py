import socket
import struct


def main():
    # You can use print statements as follows for debugging, they'll be visible when running tests.
    print("Logs from your program will appear here!")
    
    udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_socket.bind(("127.0.0.1", 2053))
    
    while True:
        try:
            buf, source = udp_socket.recvfrom(512)
    
            response = b""

             # Number of questions
            # Extract query ID (first 2 bytes)
            query_id = struct.unpack("!H", buf[:2])[0]
            flags =  struct.unpack("!H", buf[2:4])[0]
            print(f"Received query ID: {query_id}, Flags: {flags}")

            # Build DNS response header
            response = build_response_header(query_id, flags)

            response += build_question_section(buf, 12)

            print(f"Parsed QNAME: {parse_qname(buf, 12)}")
            # Build answer section
            response += anwser_section(buf)
            
            # Send response back
            udp_socket.sendto(response, source)
            print(f"Sent response to {source}")

        except Exception as e:
            print(f"Error receiving data: {e}")
            break


def get_offest(buf, offset):
    # This function is not used in the current implementation.
    # It seems to be intended to calculate the offset for the next section.
    while buf[offset] != 0:
        offset += buf[offset] + 1

    offset +=5 # skip the zero byte and QTYPE, QCLASS (2 bytes each)
    return offset

def build_response_header(query_id, Query_flags):
    # DNS response header format:
    # ID (2 bytes), Flags (2 bytes), QDCOUNT (2 bytes), ANCOUNT (2 bytes), NSCOUNT (2 bytes), ARCOUNT (2 bytes)
    
    flags = build_flags(Query_flags)
    print("Flags built:", flags)

    qdcount = 1
    ancount = 1     # Number of answers
    nscount = 0     # Number of authority records
    arcount = 0     # Number of additional records

    header = struct.pack("!HHHHHH", query_id, flags, qdcount, ancount, nscount, arcount)

    print(f"Response header: ID={query_id}, Flags={flags}, QDCOUNT={qdcount}, ANCOUNT={ancount}, NSCOUNT={nscount}, ARCOUNT={arcount}")
    # qdcount = qdcount + 1  # Assuming we have one question in the response

    return header

def build_flags(input_flags):
    # DNS flags format:
    # QR (1 bit), OPCODE (4 bits), AA (1 bit), TC (1 bit), RD (1 bit), RA (1 bit), Z (3 bits), RCODE (4 bits)
    QR = 1 # Response
    OPCODE = (input_flags >> 11) & 0xF # Extracting the opcode from flags
    AA = (input_flags >> 10) & 0x1 # Authoritative Answer
    TC = (input_flags >> 9) & 0x1 # Truncated
    RD = (input_flags >> 8) & 0x1 # Recursion Desired
    RA = (input_flags >> 7) & 0x1 # Recursion Available
    Z = (input_flags >> 4) & 0x7 # Reserved for future use, should be zero
    if(OPCODE == 0): # Standard query
        RCODE = 0 # No error
    else:
        RCODE = 4 # Not implemented, default to 4 (server failure)
    

    print(f"QR: {QR}, OPCODE: {OPCODE}, AA: {AA}, TC: {TC}, RD: {RD}, RA: {RA}, Z: {Z}, RCODE: {RCODE}")

    flags = (QR << 15)     | \
            (OPCODE << 11) | \
            (AA << 10)     | \
            (TC << 9)      | \
            (RD << 8)      | \
            (RA << 7)      | \
            (Z << 4)       | \
            RCODE  
    
    return flags   

def build_question_section(buf, offset):
    start = offset
    # Find end of QNAME (zero byte)
    while buf[offset] != 0:
        offset += buf[offset] + 1
    offset += 1  # skip the zero byte
    offset += 4  # skip QTYPE and QCLASS (2 bytes each)
    return buf[start:offset]

def anwser_section(buf):
    # This function would build the answer section of the DNS response.
    # For now, it returns an empty byte string.
    offset = 12
    while buf[offset] != 0:
        offset += buf[offset] + 1
    offset += 1  # skip zero byte

    # Získej QTYPE a QCLASS
    qtype = struct.unpack("!H", buf[offset:offset+2])[0]
    offset += 2
    qclass = struct.unpack("!H", buf[offset:offset+2])[0]
    offset += 2

    # QNAME (pointer na otázku, RFC doporučuje použít pointer 0xC00C)
    answer = b'\xc0\x0c'  # pointer na QNAME v otázce
    answer += struct.pack("!H", qtype)   # TYPE (např. 1 pro A)
    answer += struct.pack("!H", qclass)  # CLASS (např. 1 pro IN)
    answer += struct.pack("!I", 60)      # TTL (např. 60 sekund)
    answer += struct.pack("!H", 4)       # RDLENGTH (4 bajty pro IPv4)
    answer += b'\x01\x02\x03\x04'        # RDATA (IP adresa 1.2.3.4)

    return answer

def parse_qname(buf, offset):
    labels = []
    while True:
        length = buf[offset]
        if length == 0:
            offset += 1
            break
        offset += 1
        label = buf[offset:offset+length]
        labels.append(label)
        offset += length
    return labels

if __name__ == "__main__":
    main()
