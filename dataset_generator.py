import pandas as pd
import numpy as np

class IndustryLogGenerator:
    """Enterprise-grade Synthetic Traffic Generator for Web Application Firewalls."""
    def __init__(self, seed=42):
        np.random.seed(seed)
        self.clean_ips = [f"192.168.10.{i}" for i in range(100, 150)]
        self.malicious_ips = ["45.227.254.12", "185.220.101.5", "103.241.12.89"]
        self.endpoints = {
            "PUBLIC": ["/index.html", "/assets/main.js", "/api/v1/products", "/contact"],
            "SENSITIVE": ["/admin/login", "/api/v1/config/db", "/v2/auth/tokens", "/backup.sql"]
        }
        
    def generate_enterprise_dataset(self, output_path="enterprise_network_logs.csv", count=500):
        logs = []
        for _ in range(count):
            timestamp = f"{np.random.randint(0,24):02d}:{np.random.randint(0,60):02d}:{np.random.randint(0,60):02d}"
            method = np.random.choice(["GET", "POST", "PUT", "DELETE"], p=[0.7, 0.2, 0.05, 0.05])
            
            # 90% Clean Data, 10% Sophisticated Attack Vectors
            if np.random.rand() > 0.10:
                src_ip = np.random.choice(self.clean_ips)
                dest = np.random.choice(self.endpoints["PUBLIC"])
                status = np.random.choice([200, 304], p=[0.9, 0.1])
                weight = np.random.randint(150, 3000) # Bytes transferred
                vector = "BENIGN"
            else:
                src_ip = np.random.choice(self.malicious_ips)
                dest = np.random.choice(self.endpoints["SENSITIVE"])
                status = np.random.choice([401, 403, 404, 500])
                weight = np.random.randint(5, 120) # Anomalous small/large packet size
                vector = np.random.choice(["SQL-Injection", "DDoS-Flooding", "Remote-Code-Execution"])
                
            logs.append([timestamp, src_ip, dest, method, status, weight, vector])
            
        df = pd.DataFrame(logs, columns=['Timestamp', 'Source_Vertex', 'Target_Vertex', 'HTTP_Method', 'Status_Code', 'Payload_Weight', 'Threat_Vector'])
        df.to_csv(output_path, index=False)
        return df

if __name__ == "__main__":
    generator = IndustryLogGenerator()
    generator.generate_enterprise_dataset()