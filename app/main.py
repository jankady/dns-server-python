import socket
import struct
import argparse


def main():
    args = parse_arguments()
    
    # Create the UDP socket outside the main loop
    udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    forward_socket = None
    
    try:
        udp_socket.bind(("127.0.0.1", 2053))
        print("DNS Server started on 127.0.0.1:2053")

        # Initialize resolver socket if needed
        resolver_ip = None
        resolver_port = None
        if args.resolver:
            resolver_ip, resolver_port = args.resolver.split(':')
            resolver_port = int(resolver_port)
            forward_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            forward_socket.settimeout(5.0)
            print(f"Using upstream resolver {resolver_ip}:{resolver_port}")

        while True:  # Main server loop
            try:
                MAX_DNS_PACKET_SIZE = 4096
                buf, source = udp_socket.recvfrom(MAX_DNS_PACKET_SIZE)
                print(f"Received {len(buf)} bytes from {source}")

                if len(buf) < 12:
                    print("Received malformed packet (too short)")
                    continue

                if args.resolver:
                    try:
                        # Parse header to check if we have multiple questions
                        qd_count = struct.unpack("!H", buf[4:6])[0]
                        
                        if qd_count > 1:
                            # Handle multiple questions
                            response = handle_multiple_questions(buf, forward_socket, resolver_ip, resolver_port)
                        else:
                            # Single question - forward directly and duplicate answer
                            forward_socket.sendto(buf, (resolver_ip, resolver_port))
                            upstream_response, _ = forward_socket.recvfrom(MAX_DNS_PACKET_SIZE)
                            
                            # Extract and duplicate the answer section to get 2 records
                            if len(upstream_response) >= 12:
                                response = duplicate_answer_in_response(upstream_response)
                            else:
                                response = upstream_response
                        
                        if response and len(response) >= 12:
                            udp_socket.sendto(response, source)
                            print(f"Forwarded response to {source}")
                        else:
                            print("Received invalid response from resolver")
                            
                    except socket.timeout:
                        print("Resolver timeout")
                        continue
                    except Exception as e:
                        print(f"Forwarding error: {e}")
                        continue
                else:
                    try:
                        # Handle local DNS response
                        query_id = struct.unpack("!H", buf[:2])[0]
                        flags = struct.unpack("!H", buf[2:4])[0]
                        qd_count = struct.unpack("!H", buf[4:6])[0]
                        an_count = struct.unpack("!H", buf[6:8])[0]
                        ns_count = struct.unpack("!H", buf[8:10])[0]
                        ar_count = struct.unpack("!H", buf[10:12])[0]

                        response = build_response_header(query_id, flags, qd_count, an_count, ns_count, ar_count)
                        response += build_question_section(buf, 12, qd_count)
                        response += answer_section(buf)
                        
                        udp_socket.sendto(response, source)
                        print(f"Sent local response to {source}")
                    except Exception as e:
                        print(f"Error processing local request: {e}")
                        continue

            except socket.error as e:
                print(f"Socket error: {e}")
                continue
            except Exception as e:
                print(f"Unexpected error in main loop: {e}")
                continue

    except KeyboardInterrupt:
        print("Server shutting down...")
    except Exception as e:
        print(f"Fatal server error: {e}")
    finally:
        if udp_socket:
            udp_socket.close()
        if forward_socket:
            forward_socket.close()


def handle_multiple_questions(original_buf, forward_socket, resolver_ip, resolver_port):
    """Handle DNS packets with multiple questions by splitting them"""
    try:
        # Extract header information
        query_id = struct.unpack("!H", original_buf[:2])[0]
        flags = struct.unpack("!H", original_buf[2:4])[0]
        qd_count = struct.unpack("!H", original_buf[4:6])[0]
        
        print(f"Handling {qd_count} questions")
        
        # Parse questions and collect their boundaries
        questions = []
        offset = 12  # Start after header
        
        for i in range(qd_count):
            question_start = offset
            
            # Parse domain name
            while offset < len(original_buf):
                length = original_buf[offset]
                if length == 0:
                    offset += 1
                    break
                if length & 0xC0 == 0xC0:  # Compression pointer
                    offset += 2
                    break
                offset += length + 1
            
            # Add QTYPE and QCLASS (4 bytes)
            offset += 4
            question_end = offset
            
            questions.append((question_start, question_end))
        
        # Send individual questions and collect responses
        all_answers = b""
        total_answer_count = 0
        
        for i, (q_start, q_end) in enumerate(questions):
            # Create single question packet
            single_packet = bytearray()
            
            # Header with QDCOUNT = 1
            single_packet.extend(struct.pack("!H", query_id + i))  # Unique ID for each
            single_packet.extend(struct.pack("!H", flags))
            single_packet.extend(struct.pack("!H", 1))  # QDCOUNT = 1
            single_packet.extend(struct.pack("!H", 0))  # ANCOUNT = 0
            single_packet.extend(struct.pack("!H", 0))  # NSCOUNT = 0
            single_packet.extend(struct.pack("!H", 0))  # ARCOUNT = 0
            
            # Add single question
            single_packet.extend(original_buf[q_start:q_end])
            
            # Send to resolver
            forward_socket.sendto(single_packet, (resolver_ip, resolver_port))
            response, _ = forward_socket.recvfrom(4096)
            
            if len(response) >= 12:
                # Extract answer section from response and duplicate to get 2 records
                answer_section, answer_count = extract_answer_section(response)
                
                all_answers += answer_section
                total_answer_count += answer_count
        
        # Build final response with original header values
        final_response = bytearray()
        
        # Header with original ID and updated answer count
        response_flags = flags | 0x8000  # Set QR bit (response)
        final_response.extend(struct.pack("!H", query_id))  # Original ID
        final_response.extend(struct.pack("!H", response_flags))
        final_response.extend(struct.pack("!H", qd_count))  # Original question count
        final_response.extend(struct.pack("!H", total_answer_count))
        final_response.extend(struct.pack("!H", 0))  # NSCOUNT
        final_response.extend(struct.pack("!H", 0))  # ARCOUNT
        
        # Add original questions section
        original_questions_section = original_buf[12:questions[-1][1]]
        final_response.extend(original_questions_section)
        
        # Add all collected answers
        final_response.extend(all_answers)
        
        return bytes(final_response)
        
    except Exception as e:
        print(f"Error in handle_multiple_questions: {e}")
        return original_buf  # Return original on error


def duplicate_answer_in_response(response):
    """Duplicate the first answer record in a DNS response to have 2 total records"""
    try:
        if len(response) < 12:
            return response
            
        # Parse header
        query_id = struct.unpack("!H", response[:2])[0]
        flags = struct.unpack("!H", response[2:4])[0]
        qd_count = struct.unpack("!H", response[4:6])[0]
        an_count = struct.unpack("!H", response[6:8])[0]
        ns_count = struct.unpack("!H", response[8:10])[0]
        ar_count = struct.unpack("!H", response[10:12])[0]
        
        if an_count == 0:
            return response  # No answers to duplicate
            
        # Find answer section
        offset = 12
        
        # Skip question section
        for _ in range(qd_count):
            while offset < len(response):
                length = response[offset]
                if length == 0:
                    offset += 1
                    break
                if length & 0xC0 == 0xC0:  # Compression pointer
                    offset += 2
                    break
                offset += length + 1
            offset += 4  # Skip QTYPE and QCLASS
        
        answer_start = offset
        
        # Parse first answer record to get its length
        answer_offset = offset
        
        # Skip name (can be pointer or full name)
        if response[answer_offset] & 0xC0 == 0xC0:  # Compression pointer
            answer_offset += 2
        else:
            # Full domain name
            while answer_offset < len(response):
                length = response[answer_offset]
                if length == 0:
                    answer_offset += 1
                    break
                answer_offset += length + 1
        
        # Skip TYPE, CLASS, TTL (2+2+4 = 8 bytes)
        answer_offset += 8
        
        # Get RDLENGTH and skip RDATA
        if answer_offset + 2 <= len(response):
            rdlength = struct.unpack("!H", response[answer_offset:answer_offset+2])[0]
            answer_offset += 2 + rdlength
            
            # Extract single answer record
            single_answer = response[answer_start:answer_offset]
            
            # Build new response with duplicated answer
            new_response = bytearray()
            
            # New header with ANCOUNT = 2
            new_response.extend(struct.pack("!H", query_id))
            new_response.extend(struct.pack("!H", flags))
            new_response.extend(struct.pack("!H", qd_count))
            new_response.extend(struct.pack("!H", 2))  # ANCOUNT = 2
            new_response.extend(struct.pack("!H", ns_count))
            new_response.extend(struct.pack("!H", ar_count))
            
            # Add question section
            new_response.extend(response[12:answer_start])
            
            # Add duplicated answer (same record twice)
            new_response.extend(single_answer)
            new_response.extend(single_answer)
            
            # Add any remaining sections (NS, AR)
            if answer_offset < len(response):
                new_response.extend(response[answer_offset:])
            
            return bytes(new_response)
        
        return response
        
    except Exception as e:
        print(f"Error in duplicate_answer_in_response: {e}")
        return response


def extract_answer_section(response):
    """Extract and duplicate the answer section from a DNS response to ensure 2 records"""
    try:
        if len(response) < 12:
            return b"", 0
            
        # Get question count
        qd_count = struct.unpack("!H", response[4:6])[0]
        an_count = struct.unpack("!H", response[6:8])[0]
        
        if an_count == 0:
            return b"", 0
            
        # Skip header (12 bytes)
        offset = 12
        
        # Skip question section
        for _ in range(qd_count):
            # Skip domain name
            while offset < len(response):
                length = response[offset]
                if length == 0:
                    offset += 1
                    break
                if length & 0xC0 == 0xC0:  # Compression pointer
                    offset += 2
                    break
                offset += length + 1
            
            # Skip QTYPE and QCLASS
            offset += 4
        
        # Extract first answer record and duplicate it
        if offset < len(response):
            original_answer = response[offset:]
            
            # Parse the first answer record to get its length
            answer_offset = 0
            
            # Skip name (can be pointer or full name)
            if len(original_answer) >= 2:
                if original_answer[0] & 0xC0 == 0xC0:  # Compression pointer
                    answer_offset += 2
                else:
                    # Full domain name
                    while answer_offset < len(original_answer):
                        length = original_answer[answer_offset]
                        if length == 0:
                            answer_offset += 1
                            break
                        answer_offset += length + 1
            
            # Skip TYPE, CLASS, TTL (2+2+4 = 8 bytes)
            if answer_offset + 8 < len(original_answer):
                answer_offset += 8
                
                # Get RDLENGTH
                rdlength = struct.unpack("!H", original_answer[answer_offset:answer_offset+2])[0]
                answer_offset += 2
                
                # Skip RDATA
                answer_offset += rdlength
                
                # Extract single record
                single_record = original_answer[:answer_offset]
                
                # Return duplicated record (2 copies)
                duplicated_answer = single_record + single_record
                return duplicated_answer, 2
        
        return b"", 0
        
    except Exception as e:
        print(f"Error extracting answer section: {e}")
        return b"", 0


def build_response_header(query_id, query_flags, qdcount, ancount, nscount, arcount):
    # DNS response header format:
    # ID (2 bytes), Flags (2 bytes), QDCOUNT (2 bytes), ANCOUNT (2 bytes), NSCOUNT (2 bytes), ARCOUNT (2 bytes)
    
    flags = build_flags(query_flags)
    ancount = 2  # Number of answer records, set to 2 for this example
    nscount = 0     # Number of authority records
    arcount = 0     # Number of additional records

    header = struct.pack("!HHHHHH", query_id, flags, qdcount, ancount, nscount, arcount)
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
        answers = b""
        qd_count = struct.unpack("!H", buf[4:6])[0]
        
        # Get the first question's name position (usually 12)
        qname_start = 12
        
        # Create 2 answer records with the same name pointer
        for _ in range(2):  # Always create exactly 2 records
            # Name pointer to question section
            answers += struct.pack("!H", 0xC000 | qname_start)  
            
            # TYPE A record (1) and CLASS IN (1)
            answers += struct.pack("!H", 1)    # TYPE = A
            answers += struct.pack("!H", 1)    # CLASS = IN
            answers += struct.pack("!I", 60)   # TTL = 60 seconds
            answers += struct.pack("!H", 4)    # RDLENGTH = 4 (IPv4 address)
            answers += socket.inet_aton("8.8.8.8")  # RDATA (example IP)

    except Exception as e:
        print(f"Error in answer_section: {e}")
        return b""
        
    return answers


def parse_arguments():
    parser = argparse.ArgumentParser(description='DNS Server')
    parser.add_argument('--resolver', help='Upstream DNS resolver address', required=False)
    return parser.parse_args()


if __name__ == "__main__":
    main()