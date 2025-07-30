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

            # Extract query ID (first 2 bytes)
            query_id = struct.unpack("!H", buf[:2])[0]

            print(query_id)
            # Build DNS response header
            response = build_response_header(query_id)

            # Send response back
            udp_socket.sendto(response, source)

    
            udp_socket.sendto(response, source)
        except Exception as e:
            print(f"Error receiving data: {e}")
            break

def build_response_header():
    print("nic")
    


if __name__ == "__main__":
    main()
