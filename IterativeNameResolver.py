from dnslib import DNSRecord, DNSHeader, DNSBuffer, DNSQuestion, RR, QTYPE, RCODE
from socket import socket, SOCK_DGRAM, AF_INET
import random

"""
There are 13 root servers defined at https://www.iana.org/domains/root/servers
"""

ROOT_SERVER = "199.7.83.42"    # ICANN Root Server
ROOT_SERVERS = [
      "198.41.0.4","170.247.170.2","192.33.4.12","199.7.91.13","192.203.230.10",
      "192.5.5.241","192.112.36.4","198.97.190.53","192.36.148.17",
      "192.58.128.30","193.0.14.129","199.7.83.42","202.12.27.33"]
DNS_PORT = 53

def get_dns_record(udp_socket, domain:str, parent_server: str, record_type):
  q = DNSRecord.question(domain, qtype = record_type)
  q.header.rd = 0   # Recursion Desired?  NO
  print("DNS query", repr(q))
  udp_socket.sendto(q.pack(), (parent_server, DNS_PORT))
  pkt, src = udp_socket.recvfrom(8192)
  buff = DNSBuffer(pkt)
  header = DNSHeader.parse(buff)
  print("DNS header", repr(header))
  if q.header.id != header.id:
    print("Unmatched transaction")
    return
  if header.rcode != RCODE.NOERROR:
    print("Query failed")
    return header, [], [], [], src[0]
  
  for k in range(header.q):
    q = DNSQuestion.parse(buff)
    
  answers, auth, additional = [], [], []  
  for k in range(header.a):
    answers.append(RR.parse(buff))

  for k in range(header.auth):
    auth.append(RR.parse(buff))

  for k in range(header.ar):
    additional.append(RR.parse(buff))
  
  return header, answers, auth, additional, src[0]

def has_answer(answers, qname: str, qtype):
  want = get_record_type(qtype)
  for response in answers:
    if str(response.rname).lower() == qname and response.type == want:
      return True
  return False

def get_final_answers(answers, domain_name, record_type):
  qname = domain_name.lower()
  want = get_record_type(record_type)
  return [res for res in answers if str(res.rname).lower() == qname and res.rtype == want]

def get_cname_target(answers, domain_name):
  qname = domain_name.lower()
  for response in answers:
    if str(response.rname).lower() == qname and response.rtype == QTYPE.CNAME:
      return str(response.rdata.label)
  return

def get_ns(auth_rrs): 
  ns = []
  for res in auth_rrs:
    if res.rtype == QTYPE.NS:
      ns.append(str(res.rdata.label))
  return ns

def build_glue_map(additional_rrs): 
  glue = {}
  for res in additional_rrs:
    if res.rtype == QTYPE.A:
      host = str(res.rname)
      ip = str(res.rdata)
      glue.setdefault(host, []).append(ip)
  return glue

def choose_next_ip(ns_hosts, glue_map):
  for host in ns_hosts:
    ip = glue_map.get(host, [])
    if ip:
      return ip[0]
  return

def get_record_type(record_type):
  # if isinstance(record_type, int):
  #   return record_type
  if isinstance(record_type, str):
    key = record_type.strip().upper()
    if hasattr(QTYPE, key):
        return getattr(QTYPE, key)
    if key.isdigit():
        return int(key)
    try:
        return QTYPE.reverse[key]
    except Exception:
        pass




if __name__ == '__main__':
  target_type = "A"
  server = ROOT_SERVERS[0]
  sock = socket(AF_INET, SOCK_DGRAM)
  sock.settimeout(2)
  # while True:
  domain_name = input("Enter a domain name or .exit > ")

  # if domain_name == '.exit':
  #   break
  
  record_type = target_type
  current_server = server
  iterations = 0
  max_iterations = 20 #TODO change to 20 or 30

  while iterations < max_iterations:
    try: 
      print(f"\n[HOP {iterations}] Asking {current_server} for {domain_name} {record_type}")
      header, answers, authority, additional, responder_ip = get_dns_record(sock, domain_name, current_server, record_type)
      print(f"[HOP {iterations}] Reply from {responder_ip}  (TC={header.tc}, AA={header.aa}, AN={len(answers)}, NS={len(authority)}, AR={len(additional)})")
    except Exception as e: 
      print(f"Query error at {current_server}: {e}")
      break

    if has_answer(answers, domain_name, record_type):
      final = get_final_answers(answers, domain_name, record_type)
      for response in final:
        print("Final: ", response)
      break

    cname_target = get_cname_target(answers, domain_name)
    if cname_target: 
      iterations += 1
      continue

    ns_hosts = get_ns(authority)
    glue_map = build_glue_map(additional)
    next_ip = choose_next_ip(ns_hosts, glue_map)

    if next_ip:
      print(f"Iteration {iterations}. Referred to {ns_hosts[0]}. Using IP {next_ip}") 
      current_server = next_ip
    else: 
      ns_host = ns_hosts[0]
      qname = ns_host.lower()
      record_type = "A"
      current_server = random.choice(ROOT_SERVERS)
    iterations += 1

sock.close()