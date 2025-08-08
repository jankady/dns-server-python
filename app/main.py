import socket
import struct


def main():
    # You can use print statements as follows for debugging, they'll be visible when running tests.
    # print("Logs from your program will appear here!")
    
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

            qd_count = struct.unpack("!H", buf[4:6])[0]
            an_count = struct.unpack("!H", buf[6:8])[0]
            ns_count = struct.unpack("!H", buf[8:10])[0]
            ar_count = struct.unpack("!H", buf[10:12])[0]
            # Build DNS response header
            response = build_response_header(query_id, flags, qd_count, an_count, ns_count, ar_count)
            print("Header built")

            response += build_question_section(buf, 12, qd_count)
            print("Response built")

            # Build answer section
            response += answer_section(buf)
            
            # Send response back
            udp_socket.sendto(response, source)
            print(f"Sent response to {source}")

        except Exception as e:
            print(f"Error receiving data: {e}")
            break



def build_response_header(query_id, query_flags, qdcount, ancount, nscount, arcount):
    # DNS response header format:
    # ID (2 bytes), Flags (2 bytes), QDCOUNT (2 bytes), ANCOUNT (2 bytes), NSCOUNT (2 bytes), ARCOUNT (2 bytes)
    
    flags = build_flags(query_flags)
    # print("Flags built:", flags)
    ancount = 2  # Number of answer records, set to 2 for this example
    # print("qdcount:", qdcount)
    # print("ancount:", ancount)
    nscount = 0     # Number of authority records
    arcount = 0     # Number of additional records

    header = struct.pack("!HHHHHH", query_id, flags, qdcount, ancount, nscount, arcount)

    # print(f"Response header: ID={query_id}, Flags={flags}, QDCOUNT={qdcount}, ANCOUNT={ancount}, NSCOUNT={nscount}, ARCOUNT={arcount}")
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
    

    # print(f"QR: {QR}, OPCODE: {OPCODE}, AA: {AA}, TC: {TC}, RD: {RD}, RA: {RA}, Z: {Z}, RCODE: {RCODE}")

    flags = (QR << 15)     | \
            (OPCODE << 11) | \
            (AA << 10)     | \
            (TC << 9)      | \
            (RD << 8)      | \
            (RA << 7)      | \
            (Z << 4)       | \
            RCODE  
    
    return flags   

def build_question_section(buf, offset, qd_count):
# This function builds the question section of the DNS response.

    result = b""
    for _ in range(qd_count):
        start = offset
        # Zpracuj QNAME (může být pointer nebo normální)
        if buf[offset] & 0xC0 == 0xC0:
            
            pointer_offset = ((buf[offset] & 0x3F) << 8) | buf[offset + 1]
            # Zkopírujeme celé QNAME z původní lokace
            while buf[pointer_offset] != 0:
                length = buf[pointer_offset]
                result += buf[pointer_offset:pointer_offset + length + 1]
                pointer_offset += length + 1
            result += b'\x00'  # Přidej ukončovací nulu
            # Přidej QTYPE a QCLASS z aktuální pozice
            result += buf[offset + 2:offset + 6]
            offset += 6
        else:
            # Normální QNAME
            while buf[offset] != 0:
                offset += buf[offset] + 1
            offset += 1  # nula
            # QTYPE + QCLASS jsou vždy 4 byty za QNAME
            result += buf[start:offset+4]
            offset += 4
    return result

def answer_section(buf):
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
