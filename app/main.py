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
            print(f"Received data from {source}: {buf.hex()}")
            
            if len(buf) < 12:
                print("Received buffer is too short, ignoring.")
                continue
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
            print("Answer built")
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
    result = b""
    current_offset = offset
    
    try:
        for _ in range(qd_count):
            # Store question start position
            question_start = current_offset
            
            # Parse domain name
            while True:
                if current_offset >= len(buf):
                    raise ValueError("Buffer overflow while parsing domain name")
                
                length = buf[current_offset]
                
                # End of domain name
                if length == 0:
                    current_offset += 1
                    break
                
                # Compression pointer
                if length & 0xC0 == 0xC0:
                    current_offset += 2
                    break
                
                # Regular label
                current_offset += 1
                if current_offset + length > len(buf):
                    raise ValueError("Label length exceeds buffer")
                current_offset += length
            
            # Add QTYPE and QCLASS
            if current_offset + 4 > len(buf):
                raise ValueError("Buffer overflow while parsing QTYPE/QCLASS")
            
            # Copy entire question section
            section_length = current_offset - question_start + 4
            result += buf[question_start:question_start + section_length]
            current_offset += 4

    except Exception as e:
        print(f"Error in build_question_section: {e}")
        return b""

    return result

def answer_section(buf):
    try:
        offset = 12
        answers = b""
        qd_count = struct.unpack("!H", buf[4:6])[0]
        
        for _ in range(qd_count):
            qname_start = offset
            
            # Parse domain name
            while offset < len(buf):
                length = buf[offset]
                
                # End of domain name
                if length == 0:
                    offset += 1
                    break
                    
                # Compression pointer
                if length & 0xC0 == 0xC0:
                    offset += 2
                    break
                    
                # Regular label
                offset += 1
                if offset + length > len(buf):
                    raise ValueError("Label length exceeds buffer")
                offset += length
            
            # Parse QTYPE and QCLASS
            if offset + 4 > len(buf):
                raise ValueError("Buffer overflow while parsing QTYPE/QCLASS")
                
            qtype = struct.unpack("!H", buf[offset:offset+2])[0]
            qclass = struct.unpack("!H", buf[offset+2:offset+4])[0]
            offset += 4

            # Build answer record
            answers += struct.pack("!H", 0xC000 | qname_start)  # Compressed name pointer
            answers += struct.pack("!H", qtype)
            answers += struct.pack("!H", qclass)
            answers += struct.pack("!I", 60)  # TTL
            answers += struct.pack("!H", 4)   # RDLENGTH
            answers += b'\x01\x02\x03\x04'    # RDATA (IP address)

    except Exception as e:
        print(f"Error in answer_section: {e}")
        return b""
        
    return answers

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
