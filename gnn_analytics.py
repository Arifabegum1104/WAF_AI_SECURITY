import networkx as nx
import pandas as pd
import numpy as np

class MathematicalGraphWAF:
    """Graph Neural Network-inspired Spatial Invariant Firewall Topology Engine."""
    def __init__(self, log_csv_path):
        self.df = pd.read_csv(log_csv_path)
        self.G = nx.DiGraph()
        self.adjacency_matrix = None
        self._instantiate_graph_topology()

    def _instantiate_graph_topology(self):
        """Constructs Directed Bipartite-like Graph structures from Web Logs."""
        for _, row in self.df.iterrows():
            # Edge weight represents volumetric payload intensity
            if self.G.has_edge(row['Source_Vertex'], row['Target_Vertex']):
                self.G[row['Source_Vertex']][row['Target_Vertex']]['weight'] += 1
            else:
                self.G.add_edge(row['Source_Vertex'], row['Target_Vertex'], weight=1)
                
        # Generate mathematical adjacency representation
        self.adjacency_matrix = nx.adjacency_matrix(self.G).todense()

    def compute_spatial_anomaly_scores(self):
        """
        GNN Node Classification Primitive: Computes topological risk metrics 
        using structural Out-Degree Entropy and Degree Centrality Matrices.
        """
        out_degree_centrality = nx.out_degree_centrality(self.G)
        betweenness_centrality = nx.betweenness_centrality(self.G)
        
        malicious_nodes = {}
        
        for node in self.G.nodes():
            # Filter structural vertices (Ignore target URL nodes, focus on IP source vertices)
            if not str(node).startswith('/'):
                centrality_score = out_degree_centrality.get(node, 0)
                structural_risk = betweenness_centrality.get(node, 0)
                
                # Fetch telemetry data associated with this node vertex
                node_telemetry = self.df[self.df['Source_Vertex'] == node]
                error_rate = np.mean(node_telemetry['Status_Code'].isin([401, 403, 500]))
                
                # Production Hybrid Risk Matrix Formula
                anomaly_weight = (centrality_score * 0.4) + (structural_risk * 0.3) + (error_rate * 0.3)
                
                # Threat Classification Threshold (Industry Anomaly Level)
                if anomaly_weight > 0.15 and error_rate > 0.5:
                    detected_vector = node_telemetry['Threat_Vector'].iloc[0]
                    malicious_nodes[node] = {
                        "Risk_Score": round(anomaly_weight * 100, 2),
                        "Vector": detected_vector,
                        "Connections": len(node_telemetry['Target_Vertex'].unique())
                    }
                    
        return malicious_nodes, self.G