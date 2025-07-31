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
            qdcount = 1
            # Extract query ID (first 2 bytes)
            query_id = struct.unpack("!H", buf[:2])[0]

            print(query_id)
            # Build DNS response header
            response = build_response_header(query_id, qdcount)
            response += build_question_section(buf, 12)

            # Send response back
            udp_socket.sendto(response, source)
            print(f"Sent response to {source}")

        except Exception as e:
            print(f"Error receiving data: {e}")
            break

def build_question_section(buf, offset):
    start = offset
    # Find end of QNAME (zero byte)
    while buf[offset] != 0:
        offset += buf[offset] + 1
    offset += 1  # skip the zero byte
    offset += 4  # skip QTYPE and QCLASS (2 bytes each)
    return buf[start:offset]

def build_response_header(query_id, qdcount):
    # DNS response header format:
    # ID (2 bytes), Flags (2 bytes), QDCOUNT (2 bytes), ANCOUNT (2 bytes), NSCOUNT (2 bytes), ARCOUNT (2 bytes)
    
    flags = 0x8000  # Standard response, no error
    ancount = 0     # Number of answers
    nscount = 0     # Number of authority records
    arcount = 0     # Number of additional records

    header = struct.pack("!HHHHHH", query_id, flags, qdcount, ancount, nscount, arcount)
    
    # qdcount = qdcount + 1  # Assuming we have one question in the response

    return header

    def build_question_section(buf, offset):
        qname, offset = parse_qname(buf, offset)
        qtype = struct.unpack("!H", buf[offset:offset+2])[0]
        offset += 2
        qclass = struct.unpack("!H", buf[offset:offset+2])[0]
        offset += 2
        question = struct.pack("!HHH", qname, qtype, qclass)
        print(f"Parsed question: {qname}, Type: {qtype}, Class: {qclass}")

        # Build the question section
        return question

def parse(buf, offset):
    qname, offset = parse_qname(buf, offset)
    qtype = struct.unpack("!H", buf[offset:offset+2])[0]
    offset += 2
    qclass = struct.unpack("!H", buf[offset:offset+2])[0]
    offset += 2
    question = struct.pack("!HHH", qname, qtype, qclass)
    print(f"Parsed question: {qname}, Type: {qtype}, Class: {qclass}")

    # Build the question section
    return question

def parse_qname(buf, offset):
    labels = []
    while True:
        length = buf[offset]
        if length == 0:
            offset += 1
            break
        offset += 1
        label = buf[offset:offset+length].decode()
        labels.append(label)
        offset += length
    return ".".join(labels), offset

if __name__ == "__main__":
    main()
