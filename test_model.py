#!/usr/bin/env python3
"""
Network Traffic VAE Analysis Dashboard
Web application for analyzing network traffic patterns using trained VAE model
"""

from flask import Flask, render_template, jsonify, request, send_from_directory
import json
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import Dataset, DataLoader
from sklearn.preprocessing import StandardScaler
import plotly.graph_objs as go
import plotly.utils
from datetime import datetime
import os
import base64
from io import BytesIO
import matplotlib.pyplot as plt
import seaborn as sns
import warnings
warnings.filterwarnings('ignore')

app = Flask(__name__)

class NetworkTrafficDataset(Dataset):
    """Dataset class for network traffic data"""
    
    def __init__(self, data, scaler=None, fit_scaler=True):
        self.features = self._extract_features(data)
        
        if scaler is None:
            self.scaler = StandardScaler()
        else:
            self.scaler = scaler
        
        if fit_scaler:
            self.features_scaled = self.scaler.fit_transform(self.features)
        else:
            self.features_scaled = self.scaler.transform(self.features)
        
        self.features_tensor = torch.FloatTensor(self.features_scaled)
    
    def _extract_features(self, data):
        """Extract numerical features from packet data"""
        features_list = []
        
        for packet in data['packets']:
            feature_vector = []
            
            # Timing features
            timing = packet.get('timing_details', {})
            feature_vector.extend([
                timing.get('time_since_start_seconds', 0),
                timing.get('packet_number', 0)
            ])
            
            # Statistical features
            stats = packet.get('statistical_details', {})
            feature_vector.extend([
                stats.get('total_packet_size', 0),
                stats.get('ethernet_header_size', 0),
                stats.get('ip_header_size', 0),
                stats.get('tcp_header_size', 0),
                stats.get('payload_size', 0),
                stats.get('overhead_percentage', 0),
                stats.get('efficiency_percentage', 0)
            ])
            
            # IP layer features
            ip_details = packet.get('ip_details', {})
            feature_vector.extend([
                ip_details.get('version', 0),
                ip_details.get('header_length_bytes', 0),
                ip_details.get('type_of_service', 0),
                ip_details.get('total_length', 0),
                ip_details.get('identification', 0),
                ip_details.get('flags', 0),
                ip_details.get('fragment_offset', 0),
                ip_details.get('time_to_live', 0),
                ip_details.get('protocol', 0),
                ip_details.get('header_checksum', 0)
            ])
            
            # TCP layer features
            tcp_details = packet.get('tcp_details', {})
            feature_vector.extend([
                tcp_details.get('src_port', 0),
                tcp_details.get('dst_port', 0),
                tcp_details.get('sequence_number', 0) % 1000000,
                tcp_details.get('acknowledgment_number', 0) % 1000000,
                tcp_details.get('data_offset_bytes', 0),
                tcp_details.get('flags', 0),
                tcp_details.get('window_size', 0),
                tcp_details.get('checksum', 0),
                tcp_details.get('urgent_pointer', 0)
            ])
            
            # TCP flags as binary features
            active_flags = tcp_details.get('active_flags', [])
            feature_vector.extend([
                1 if 'SYN' in active_flags else 0,
                1 if 'ACK' in active_flags else 0,
                1 if 'FIN' in active_flags else 0,
                1 if 'RST' in active_flags else 0,
                1 if 'PSH' in active_flags else 0,
                1 if 'URG' in active_flags else 0
            ])
            
            # Payload features
            payload = packet.get('payload_details', {})
            feature_vector.extend([
                1 if payload.get('has_payload', False) else 0,
                payload.get('payload_size', 0),
                payload.get('payload_entropy', 0),
                payload.get('printable_chars', 0),
                payload.get('binary_chars', 0)
            ])
            
            # Additional derived features
            src_port = tcp_details.get('src_port', 0)
            dst_port = tcp_details.get('dst_port', 0)
            feature_vector.extend([
                1 if src_port < 1024 else 0,  # Well-known source port
                1 if dst_port < 1024 else 0,  # Well-known dest port
                abs(src_port - dst_port),     # Port difference
                stats.get('tcp_header_size', 0) / max(stats.get('total_packet_size', 1), 1)  # Header ratio
            ])
            
            features_list.append(feature_vector)
        
        return np.array(features_list, dtype=np.float32)
    
    def __len__(self):
        return len(self.features_tensor)
    
    def __getitem__(self, idx):
        return self.features_tensor[idx]

class NetworkVAE(nn.Module):
    """Variational Autoencoder for Network Traffic"""
    
    def __init__(self, input_dim, hidden_dim=128, latent_dim=32):
        super(NetworkVAE, self).__init__()
        
        self.input_dim = input_dim
        self.hidden_dim = hidden_dim
        self.latent_dim = latent_dim
        
        # Encoder
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, hidden_dim * 2),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(hidden_dim * 2, hidden_dim),
            nn.ReLU(),
            nn.Dropout(0.2)
        )
        
        # Latent space
        self.fc_mu = nn.Linear(hidden_dim, latent_dim)
        self.fc_logvar = nn.Linear(hidden_dim, latent_dim)
        
        # Decoder
        self.decoder = nn.Sequential(
            nn.Linear(latent_dim, hidden_dim),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(hidden_dim, hidden_dim * 2),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(hidden_dim * 2, input_dim)
        )
    
    def encode(self, x):
        h = self.encoder(x)
        mu = self.fc_mu(h)
        logvar = self.fc_logvar(h)
        return mu, logvar
    
    def reparameterize(self, mu, logvar):
        std = torch.exp(0.5 * logvar)
        eps = torch.randn_like(std)
        return mu + eps * std
    
    def decode(self, z):
        return self.decoder(z)
    
    def forward(self, x):
        mu, logvar = self.encode(x)
        z = self.reparameterize(mu, logvar)
        recon_x = self.decode(z)
        return recon_x, mu, logvar
    
    def get_latent_representation(self, x):
        """Get latent representation for analysis"""
        mu, logvar = self.encode(x)
        return mu

class NetworkVAETrainer:
    """Simplified trainer class for inference only"""
    
    def __init__(self, json_file='normal.json', training_dir='vae_training'):
        self.json_file = json_file
        self.training_dir = training_dir
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        self.model = None
        self.dataset = None
        self.scaler = None
        
    def load_data(self):
        """Load and prepare dataset"""
        try:
            with open(self.json_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            self.dataset = NetworkTrafficDataset(data)
            self.scaler = self.dataset.scaler
            return True
        except Exception as e:
            print(f"Error loading data: {e}")
            return False
    
    def load_model(self, model_path):
        """Load trained model"""
        try:
            # Check if file exists in training directory first
            if not os.path.isabs(model_path):  # If not absolute path
                training_path = os.path.join(self.training_dir, model_path)
                if os.path.exists(training_path):
                    model_path = training_path
                elif not os.path.exists(model_path):
                    # Try to find in training directory
                    training_path = os.path.join(self.training_dir, model_path)
                    if os.path.exists(training_path):
                        model_path = training_path
                    else:
                        print(f"Model file not found: {model_path} (also checked in {self.training_dir})")
                        return False
            
            # Load model state with weights_only=False for sklearn compatibility
            checkpoint = torch.load(model_path, map_location=self.device, weights_only=False)
            
            # Initialize model
            if self.dataset is None:
                print("Dataset must be loaded first!")
                return False
                
            input_dim = self.dataset.features.shape[1]
            self.model = NetworkVAE(input_dim)
            self.model.load_state_dict(checkpoint['model_state_dict'])
            self.model.to(self.device)
            self.model.eval()
            
            # Restore scaler if available in checkpoint
            if 'scaler' in checkpoint:
                self.scaler = checkpoint['scaler']
                print("✅ Scaler restored from checkpoint")
            else:
                self.scaler = self.dataset.scaler
                print("⚠️ Using dataset scaler (scaler not found in checkpoint)")
            
            print(f"✅ Model loaded from {model_path}")
            return True
        except Exception as e:
            print(f"Error loading model: {e}")
            return False
    
    def detect_anomalies(self, data, threshold_percentile=95):
        """Detect anomalies using reconstruction error"""
        if self.model is None:
            return None, None
            
        try:
            # Create dataset for new data
            test_dataset = NetworkTrafficDataset(data, scaler=self.scaler, fit_scaler=False)
            test_loader = DataLoader(test_dataset, batch_size=64, shuffle=False)
            
            reconstruction_errors = []
            
            with torch.no_grad():
                for batch in test_loader:
                    batch = batch.to(self.device)
                    recon_batch, mu, logvar = self.model(batch)
                    
                    # Calculate MSE for each sample
                    mse = torch.mean((recon_batch - batch) ** 2, dim=1)
                    reconstruction_errors.extend(mse.cpu().numpy())
            
            reconstruction_errors = np.array(reconstruction_errors)
            threshold = np.percentile(reconstruction_errors, threshold_percentile)
            anomalies = reconstruction_errors > threshold
            
            return reconstruction_errors, anomalies
            
        except Exception as e:
            print(f"Error in anomaly detection: {e}")
            return None, None
    
    def analyze_latent_space(self):
        """Get latent space representations"""
        if self.model is None or self.dataset is None:
            return None
            
        try:
            data_loader = DataLoader(self.dataset, batch_size=64, shuffle=False)
            latent_representations = []
            
            with torch.no_grad():
                for batch in data_loader:
                    batch = batch.to(self.device)
                    mu, _ = self.model.encode(batch)
                    latent_representations.extend(mu.cpu().numpy())
            
            return np.array(latent_representations)
            
        except Exception as e:
            print(f"Error in latent space analysis: {e}")
            return None

class DashboardAnalyzer:
    def __init__(self):
        self.trainer = None
        self.data = None
        self.reconstruction_errors = None
        self.latent_representations = None
        self.anomalies = None
        self.model_loaded = False
        
    def load_model_and_data(self):
        """Load the trained model and data"""
        try:
            # Initialize trainer
            self.trainer = NetworkVAETrainer('normal.json', training_dir='vae_training')
            
            # Load data first
            if not self.trainer.load_data():
                print("❌ Failed to load data from normal.json")
                return False
                
            # Try to load a trained model (check training directory first)
            model_found = False
            model_files = [
                'final_network_vae.pth', 
                'best_network_vae.pth', 
                'network_vae_model.pth'
            ]
            
            for model_file in model_files:
                # First check in training directory
                training_path = os.path.join('vae_training', model_file)
                if os.path.exists(training_path):
                    try:
                        if self.trainer.load_model(model_file):  # trainer will look in training_dir
                            self.model_loaded = True
                            model_found = True
                            print(f"✅ Loaded model from {training_path}")
                            break
                    except Exception as e:
                        print(f"⚠️ Failed to load {training_path}: {e}")
                        continue
                # Then check current directory
                elif os.path.exists(model_file):
                    try:
                        if self.trainer.load_model(model_file):
                            self.model_loaded = True
                            model_found = True
                            print(f"✅ Loaded model from {model_file}")
                            break
                        else:
                            print(f"⚠️ Model file exists but failed to load: {model_file}")
                    except Exception as e:
                        print(f"⚠️ Failed to load {model_file}: {e}")
                        continue
            
            if not model_found:
                print("❌ No trained model found!")
                print("💡 To train a real model, run: python train_VAE_model.py")
                return False
            
            # Load original JSON data
            with open('normal.json', 'r') as f:
                self.data = json.load(f)
                
            return True
            
        except Exception as e:
            print(f"Error loading model/data: {e}")
            return False
    
    def analyze_data(self):
        """Perform comprehensive analysis"""
        if not self.model_loaded or self.trainer.model is None:
            return False
            
        # Use the real model to analyze data
        self.reconstruction_errors, self.anomalies = self.trainer.detect_anomalies(
            self.data, threshold_percentile=95
        )
        
        # Get latent representations
        self.latent_representations = self.trainer.analyze_latent_space()
        
        if self.reconstruction_errors is None or self.anomalies is None:
            return False
        
        return True
    
    def get_dashboard_stats(self):
        """Get comprehensive dashboard statistics"""
        if not self.data:
            return {}
            
        packets = self.data.get('packets', [])
        meta = self.data.get('capture_metadata', {})
        
        # Basic stats
        total_packets = len(packets)
        total_anomalies = np.sum(self.anomalies) if self.anomalies is not None else 0
        anomaly_rate = (total_anomalies / total_packets * 100) if total_packets > 0 else 0
        
        # Traffic analysis
        total_bytes = sum(p.get('statistical_details', {}).get('total_packet_size', 0) for p in packets)
        avg_packet_size = total_bytes / total_packets if total_packets > 0 else 0
        
        # Protocol analysis
        tcp_flags_count = {}
        port_usage = {}
        ip_addresses = set()
        
        for packet in packets:
            # TCP flags
            flags = packet.get('tcp_details', {}).get('active_flags', [])
            for flag in flags:
                tcp_flags_count[flag] = tcp_flags_count.get(flag, 0) + 1
            
            # Ports
            src_port = packet.get('tcp_details', {}).get('src_port', 0)
            dst_port = packet.get('tcp_details', {}).get('dst_port', 0)
            port_usage[src_port] = port_usage.get(src_port, 0) + 1
            port_usage[dst_port] = port_usage.get(dst_port, 0) + 1
            
            # IPs
            src_ip = packet.get('ip_details', {}).get('src_ip', '')
            dst_ip = packet.get('ip_details', {}).get('dst_ip', '')
            ip_addresses.add(src_ip)
            ip_addresses.add(dst_ip)
        
        # Model performance stats
        model_stats = {}
        if self.reconstruction_errors is not None:
            model_stats = {
                'mean_error': float(np.mean(self.reconstruction_errors)),
                'std_error': float(np.std(self.reconstruction_errors)),
                'min_error': float(np.min(self.reconstruction_errors)),
                'max_error': float(np.max(self.reconstruction_errors)),
                'threshold_95': float(np.percentile(self.reconstruction_errors, 95)),
                'threshold_99': float(np.percentile(self.reconstruction_errors, 99))
            }
        
        return {
            'basic_stats': {
                'total_packets': total_packets,
                'total_anomalies': int(total_anomalies),
                'anomaly_rate': round(anomaly_rate, 2),
                'total_bytes': total_bytes,
                'avg_packet_size': round(avg_packet_size, 2),
                'unique_ips': len(ip_addresses),
                'capture_duration': meta.get('capture_duration_seconds', 0)
            },
            'protocol_stats': {
                'tcp_flags': dict(sorted(tcp_flags_count.items(), key=lambda x: x[1], reverse=True)[:10]),
                'top_ports': dict(sorted(port_usage.items(), key=lambda x: x[1], reverse=True)[:10])
            },
            'model_stats': model_stats,
            'capture_metadata': meta
        }
    
    def get_sample_packets(self, count=5):
        """Get sample packets with their inference results"""
        if not self.data or self.reconstruction_errors is None:
            return []
            
        packets = self.data.get('packets', [])
        
        # Get diverse samples: normal and anomalous
        normal_indices = np.where(~self.anomalies)[0]
        anomalous_indices = np.where(self.anomalies)[0]
        
        sample_indices = []
        
        # Add some normal samples
        if len(normal_indices) > 0:
            normal_sample = np.random.choice(normal_indices, 
                                           size=min(3, len(normal_indices)), 
                                           replace=False)
            sample_indices.extend(normal_sample)
        
        # Add some anomalous samples
        if len(anomalous_indices) > 0:
            anomaly_sample = np.random.choice(anomalous_indices, 
                                            size=min(2, len(anomalous_indices)), 
                                            replace=False)
            sample_indices.extend(anomaly_sample)
        
        # Fill remaining with random if needed
        while len(sample_indices) < count and len(sample_indices) < len(packets):
            remaining_indices = [i for i in range(len(packets)) if i not in sample_indices]
            if remaining_indices:
                sample_indices.append(np.random.choice(remaining_indices))
        
        sample_packets = []
        for idx in sample_indices[:count]:
            packet = packets[idx]
            error = float(self.reconstruction_errors[idx])
            is_anomaly = bool(self.anomalies[idx])
            confidence = float((1 - min(error / np.percentile(self.reconstruction_errors, 99), 1.0)) * 100)
            
            sample_packets.append({
                'index': int(idx),
                'packet_data': packet,
                'reconstruction_error': round(error, 6),
                'is_anomaly': is_anomaly,
                'confidence_score': round(confidence, 2),
                'anomaly_threshold': round(float(np.percentile(self.reconstruction_errors, 95)), 6)
            })
        
        return sample_packets

# Initialize global analyzer
analyzer = DashboardAnalyzer()

@app.route('/')
def index():
    """Main dashboard page"""
    return render_template('dashboard.html')

@app.route('/api/initialize')
def initialize():
    """Initialize the model and data"""
    success = analyzer.load_model_and_data()
    if success:
        success = analyzer.analyze_data()
    
    return jsonify({
        'success': success,
        'model_loaded': analyzer.model_loaded,
        'message': 'Model and data loaded successfully!' if success else 'Failed to load model/data'
    })

@app.route('/api/stats')
def get_stats():
    """Get dashboard statistics"""
    if not analyzer.model_loaded:
        return jsonify({'error': 'Model not loaded. Please ensure a trained model is available.'})
    
    stats = analyzer.get_dashboard_stats()
    return jsonify(stats)

@app.route('/api/sample_packets')
def get_sample_packets():
    """Get sample packets with inference results"""
    if not analyzer.model_loaded:
        return jsonify({'error': 'Model not loaded. Please ensure a trained model is available.'})
    
    samples = analyzer.get_sample_packets()
    return jsonify({'samples': samples})

@app.route('/api/charts/reconstruction_errors')
def reconstruction_errors_chart():
    """Generate reconstruction errors chart"""
    if analyzer.reconstruction_errors is None:
        return jsonify({'error': 'No reconstruction errors available. Model not loaded or analysis failed.'})
    
    errors = analyzer.reconstruction_errors
    
    # Create histogram
    trace = go.Histogram(
        x=errors,
        nbinsx=50,
        name='Reconstruction Errors',
        marker_color='skyblue',
        opacity=0.7
    )
    
    # Add threshold lines
    threshold_95 = np.percentile(errors, 95)
    threshold_99 = np.percentile(errors, 99)
    
    layout = go.Layout(
        title='Distribution of Reconstruction Errors',
        xaxis_title='Reconstruction Error (MSE)',
        yaxis_title='Frequency',
        shapes=[
            dict(
                type='line',
                x0=threshold_95, x1=threshold_95,
                y0=0, y1=1,
                yref='paper',
                line=dict(color='orange', width=2, dash='dash'),
                name='95th Percentile'
            ),
            dict(
                type='line',
                x0=threshold_99, x1=threshold_99,
                y0=0, y1=1,
                yref='paper',
                line=dict(color='red', width=2, dash='dash'),
                name='99th Percentile'
            )
        ]
    )
    
    fig = go.Figure(data=[trace], layout=layout)
    return jsonify(json.loads(plotly.utils.PlotlyJSONEncoder().encode(fig)))

@app.route('/api/charts/latent_space')
def latent_space_chart():
    """Generate latent space visualization"""
    if analyzer.latent_representations is None:
        return jsonify({'error': 'No latent representations available. Model not loaded or analysis failed.'})
    
    latent_data = analyzer.latent_representations
    
    # 2D scatter plot of first two latent dimensions
    trace = go.Scatter(
        x=latent_data[:, 0],
        y=latent_data[:, 1],
        mode='markers',
        marker=dict(
            size=4,
            opacity=0.6,
            color='lightblue'
        ),
        name='Network Packets'
    )
    
    layout = go.Layout(
        title='Latent Space Representation (First 2 Dimensions)',
        xaxis_title='Latent Dimension 0',
        yaxis_title='Latent Dimension 1'
    )
    
    fig = go.Figure(data=[trace], layout=layout)
    return jsonify(json.loads(plotly.utils.PlotlyJSONEncoder().encode(fig)))

@app.route('/api/charts/traffic_timeline')
def traffic_timeline_chart():
    """Generate traffic timeline chart"""
    if not analyzer.data:
        return jsonify({'error': 'No data available. Model not loaded or data loading failed.'})
    
    packets = analyzer.data.get('packets', [])
    
    # Extract timestamps and sizes
    timestamps = []
    sizes = []
    anomaly_flags = []
    
    for i, packet in enumerate(packets):
        timing = packet.get('timing_details', {})
        stats = packet.get('statistical_details', {})
        
        time_since_start = timing.get('time_since_start_seconds', 0)
        packet_size = stats.get('total_packet_size', 0)
        is_anomaly = analyzer.anomalies[i] if analyzer.anomalies is not None else False
        
        timestamps.append(time_since_start)
        sizes.append(packet_size)
        anomaly_flags.append(is_anomaly)
    
    # Create normal and anomaly traces
    normal_indices = [i for i, is_anom in enumerate(anomaly_flags) if not is_anom]
    anomaly_indices = [i for i, is_anom in enumerate(anomaly_flags) if is_anom]
    
    traces = []
    
    if normal_indices:
        traces.append(go.Scatter(
            x=[timestamps[i] for i in normal_indices],
            y=[sizes[i] for i in normal_indices],
            mode='markers',
            marker=dict(size=4, color='green', opacity=0.6),
            name='Normal Traffic'
        ))
    
    if anomaly_indices:
        traces.append(go.Scatter(
            x=[timestamps[i] for i in anomaly_indices],
            y=[sizes[i] for i in anomaly_indices],
            mode='markers',
            marker=dict(size=6, color='red', opacity=0.8),
            name='Anomalous Traffic'
        ))
    
    layout = go.Layout(
        title='Network Traffic Timeline',
        xaxis_title='Time Since Start (seconds)',
        yaxis_title='Packet Size (bytes)'
    )
    
    fig = go.Figure(data=traces, layout=layout)
    return jsonify(json.loads(plotly.utils.PlotlyJSONEncoder().encode(fig)))

if __name__ == '__main__':
    app.run(debug=True, port=5000)