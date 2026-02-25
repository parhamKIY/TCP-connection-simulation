import socket
import threading
import time
import json
import random
import queue


PROB_LOSS = 0.15
PROB_CORRUPT = 0.1
PROB_DUPLICATE = 0.05
PROB_DELAY = 0.1
MAX_DELAY = 1.0
TIMEOUT_VAL = 2.0

SERVER_ADDR = ('127.0.0.1', 12345)
CLIENT_ADDR = ('127.0.0.1', 54321)



def calculate_checksum(data):
    if len(data) % 2 == 1: data += " "
    res = 0
    for i in range(0, len(data), 2):
        w = (ord(data[i]) << 8) + (ord(data[i + 1]))
        res += w
        res = (res & 0xFFFF) + (res >> 16)
    return ~res & 0xFFFF


def make_packet(seq_num, msg_type, data=""):
    packet_dict = {
        'type': msg_type,  # SYN, SYN-ACK, DATA, ACK, FIN, FIN-ACK
        'seq': seq_num,
        'length': len(data),
        'checksum': calculate_checksum(data),
        'payload': data
    }
    return json.dumps(packet_dict).encode('utf-8')


def safe_extract_packet(raw_bytes):
    try:
        return json.loads(raw_bytes.decode('utf-8'))
    except:
        return None


def is_corrupt(packet_dict):
    if packet_dict is None: return True
    return calculate_checksum(packet_dict['payload']) != packet_dict['checksum']



class UnreliableSocket:
    def __init__(self, local_addr):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(local_addr)

    def sendto(self, data, addr):

        if random.random() < PROB_LOSS:
            print(f"      [Network] ! Packet LOST.")
            return

        actual_data = data

        if random.random() < PROB_CORRUPT:
            print(f"      [Network] ! Packet CORRUPTED.")
            actual_data = data[:-1] + b'\xff'


        if random.random() < PROB_DELAY:
            d = random.uniform(0, MAX_DELAY)
            print(f"      [Network] ! Delaying packet for {d:.2f}s.")
            time.sleep(d)


        count = 2 if random.random() < PROB_DUPLICATE else 1
        for i in range(count):
            if count > 1: print(f"      [Network] ! Sending DUPLICATE #{i + 1}")
            self.sock.sendto(actual_data, addr)

    def recvfrom(self, bufsize):
        return self.sock.recvfrom(bufsize)


class RDTSocket:
    def __init__(self, local_addr, remote_addr, name="Node"):
        self.network = UnreliableSocket(local_addr)
        self.remote_addr = remote_addr
        self.name = name

        self.state = 'CLOSED'
        self.seq_num = 0
        self.expected_seq = 0

        self.recv_queue = queue.Queue()
        self.ack_event = threading.Event()
        self.last_ack_val = -1
        self.last_type_received = ""

        self.stop_thread = False
        self.listen_thread = threading.Thread(target=self._listen_loop, daemon=True)
        self.listen_thread.start()

    def _listen_loop(self):
        while not self.stop_thread:
            try:
                self.network.sock.settimeout(0.5)
                raw_data, addr = self.network.recvfrom(4096)
                packet = safe_extract_packet(raw_data)

                if is_corrupt(packet):
                    print(f"[{self.name} Receiver] ! CORRUPT packet. Resending last ACK ({1 - self.expected_seq})")
                    self._send_ctrl(1 - self.expected_seq, addr, 'ACK')
                    continue

                p_type, p_seq = packet['type'], packet['seq']

                if p_type in ['ACK', 'SYN-ACK', 'FIN-ACK']:
                    print(f"[{self.name} Sender] Received {p_type} for Seq {p_seq}")
                    self.last_ack_val = p_seq
                    self.last_type_received = p_type
                    self.ack_event.set()

                #handshake management
                elif p_type == 'SYN':
                    print(f"[{self.name} Handshake] Received SYN. Sending SYN-ACK {p_seq}")
                    self._send_ctrl(p_seq, addr, 'SYN-ACK')
                    self.state = 'ESTABLISHED'

                # teardown management
                elif p_type == 'FIN':
                    print(f"[{self.name} Teardown] Received FIN. Sending FIN-ACK")
                    self._send_ctrl(p_seq, addr, 'FIN-ACK')
                    self.state = 'CLOSED'

                #data management
                elif p_type == 'DATA':
                    if p_seq == self.expected_seq:
                        print(f"[{self.name} Receiver] Valid DATA Seq {p_seq} received: '{packet['payload']}'")
                        self.recv_queue.put(packet['payload'])
                        self._send_ctrl(p_seq, addr, 'ACK')
                        self.expected_seq = 1 - self.expected_seq
                    else:
                        print(f"[{self.name} Receiver] Duplicate DATA Seq {p_seq}. Resending ACK.")
                        self._send_ctrl(p_seq, addr, 'ACK')

            except (socket.timeout, Exception):
                continue

    def _send_ctrl(self, seq, addr, msg_type):
        # controlling ack like ack and syn_ack
        pkt = make_packet(seq, msg_type, "")
        self.network.sendto(pkt, addr)

    def handshake(self):
        #handshaking for transmission
        print(f"\n[{self.name} Handshake] Sending SYN...")
        self.state = 'SYN_SENT'
        pkt = make_packet(0, 'SYN', "")

        while self.state != 'ESTABLISHED':
            self.ack_event.clear()
            self.network.sendto(pkt, self.remote_addr)
            if self.ack_event.wait(timeout=TIMEOUT_VAL):
                if self.last_type_received == 'SYN-ACK':
                    print(f"[{self.name} Handshake] Connection ESTABLISHED.")
                    self.state = 'ESTABLISHED'
                    self._send_ctrl(0, self.remote_addr, 'ACK')
                    break
            print(f"[{self.name} Handshake] SYN Timeout. Retrying...")

    def rdt_send(self, data):
        #rdt part
        if self.state != 'ESTABLISHED': self.handshake()

        print(f"\n[{self.name} Sender] Layer Request: Send '{data}' (Seq {self.seq_num})")
        pkt = make_packet(self.seq_num, 'DATA', data)

        while True:
            self.ack_event.clear()
            self.network.sendto(pkt, self.remote_addr)
            if self.ack_event.wait(timeout=TIMEOUT_VAL):
                if self.last_ack_val == self.seq_num and self.last_type_received == 'ACK':
                    print(f"[{self.name} Sender] Correct ACK received. State moves to {1 - self.seq_num}")
                    self.seq_num = 1 - self.seq_num
                    break
            print(f"[{self.name} Sender] TIMEOUT! Resending Seq {self.seq_num}...")

    def rdt_recv(self):
        return self.recv_queue.get()

    def close(self):
        #close connection
        if self.state == 'ESTABLISHED':
            print(f"\n[{self.name} Teardown] Sending FIN...")
            pkt = make_packet(0, 'FIN', "")
            self.ack_event.clear()
            self.network.sendto(pkt, self.remote_addr)
            self.ack_event.wait(timeout=TIMEOUT_VAL)
            print(f"[{self.name} Teardown] Connection CLOSED.")

        time.sleep(1)
        self.stop_thread = True
        self.network.sock.close()


# test

def run_server():
    server = RDTSocket(SERVER_ADDR, CLIENT_ADDR, name="Server")
    print("--- Server is Listening ---")
    msg = server.rdt_recv()
    print(f"\n   [App Layer] Final Delivery: {msg}")
    server.close()


def run_client():
    time.sleep(1)
    client = RDTSocket(CLIENT_ADDR, SERVER_ADDR, name="Client")
    client.rdt_send("Phase 3 Complete")
    client.close()



t1 = threading.Thread(target=run_server)
t2 = threading.Thread(target=run_client)
t1.start()
t2.start()
t1.join()
t2.join()
print("\n=== End of Simulation ===")