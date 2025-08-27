#!/usr/bin/env python3
"""
Network Traffic Variational Autoencoder (VAE)
Trains on normal network traffic patterns from JSON data
"""

import json
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
import torch.optim as optim
import torch.nn.functional as F
from torch.utils.data import Dataset, DataLoader
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime
import pickle
import os
import warnings
warnings.filterwarnings('ignore')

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
                tcp_details.get('sequence_number', 0) % 1000000,  # Normalize large seq numbers
                tcp_details.get('acknowledgment_number', 0) % 1000000,
                tcp_details.get('data_offset_bytes', 0),
                tcp_details.get('flags', 0),
                tcp_details.get('window_size', 0),
                tcp_details.get('checksum', 0),
                tcp_details.get('urgent_pointer', 0)
            ])
            
            # TCP flags as binary features
            active_flags = tcp_details.get('active_flags', [])
            flag_features = [
                1 if 'SYN' in active_flags else 0,
                1 if 'ACK' in active_flags else 0,
                1 if 'FIN' in active_flags else 0,
                1 if 'RST' in active_flags else 0,
                1 if 'PSH' in active_flags else 0,
                1 if 'URG' in active_flags else 0
            ]
            feature_vector.extend(flag_features)
            
            # Payload features
            payload = packet.get('payload_details', {})
            feature_vector.extend([
                1 if payload.get('has_payload', False) else 0,
                payload.get('payload_size', 0),
                payload.get('payload_entropy', 0),
                payload.get('printable_chars', 0),
                payload.get('binary_chars', 0)
            ])
            
            # Connection flow features (derived)
            feature_vector.extend([
                1 if tcp_details.get('src_port', 0) < 1024 else 0,  # Well-known port source
                1 if tcp_details.get('dst_port', 0) < 1024 else 0,  # Well-known port dest
                tcp_details.get('src_port', 0) - tcp_details.get('dst_port', 0),  # Port difference
                stats.get('total_packet_size', 0) / max(stats.get('payload_size', 1), 1)  # Header ratio
            ])
            
            features_list.append(feature_vector)
        
        return np.array(features_list, dtype=np.float32)
    
    def __len__(self):
        return len(self.features_tensor)
    
    def __getitem__(self, idx):
        return self.features_tensor[idx]
    
    def get_feature_names(self):
        """Return feature names for interpretation"""
        return [
            'time_since_start', 'packet_number',
            'total_size', 'eth_header_size', 'ip_header_size', 'tcp_header_size',
            'payload_size', 'overhead_pct', 'efficiency_pct',
            'ip_version', 'ip_header_len', 'ip_tos', 'ip_total_len', 'ip_id',
            'ip_flags', 'ip_frag_offset', 'ip_ttl', 'ip_protocol', 'ip_checksum',
            'tcp_src_port', 'tcp_dst_port', 'tcp_seq', 'tcp_ack',
            'tcp_data_offset', 'tcp_flags', 'tcp_window', 'tcp_checksum', 'tcp_urgent',
            'flag_syn', 'flag_ack', 'flag_fin', 'flag_rst', 'flag_psh', 'flag_urg',
            'has_payload', 'payload_size_2', 'payload_entropy', 'printable_chars', 'binary_chars',
            'src_wellknown', 'dst_wellknown', 'port_diff', 'header_ratio'
        ]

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
    """Main trainer class for Network VAE"""
    
    def __init__(self, json_file='normal.json', hidden_dim=128, latent_dim=32, training_dir='vae_training'):
        self.json_file = json_file
        self.hidden_dim = hidden_dim
        self.latent_dim = latent_dim
        self.training_dir = training_dir
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        
        # Create training directory if it doesn't exist
        os.makedirs(self.training_dir, exist_ok=True)
        
        print(f"🚀 Using device: {self.device}")
        print(f"📁 Training directory: {self.training_dir}")
        
        # Initialize components
        self.model = None
        self.dataset = None
        self.train_loader = None
        self.test_loader = None
        self.train_losses = []
        self.reconstruction_losses = []
        self.kl_losses = []
    
    def load_data(self):
        """Load and prepare dataset"""
        print(f"📂 Loading data from {self.json_file}...")
        
        try:
            with open(self.json_file, 'r') as f:
                data = json.load(f)
            
            print(f"✅ Loaded {len(data.get('packets', []))} packets")
            
            # Create dataset
            self.dataset = NetworkTrafficDataset(data)
            print(f"📊 Extracted {self.dataset.features.shape[1]} features per packet")
            print(f"📈 Feature names: {len(self.dataset.get_feature_names())}")
            
            # Split data
            train_indices, test_indices = train_test_split(
                range(len(self.dataset)), test_size=0.2, random_state=42
            )
            
            train_dataset = torch.utils.data.Subset(self.dataset, train_indices)
            test_dataset = torch.utils.data.Subset(self.dataset, test_indices)
            
            # Create data loaders
            self.train_loader = DataLoader(train_dataset, batch_size=32, shuffle=True)
            self.test_loader = DataLoader(test_dataset, batch_size=32, shuffle=False)
            
            print(f"🎯 Training samples: {len(train_dataset)}")
            print(f"🔍 Test samples: {len(test_dataset)}")
            
            return True
            
        except Exception as e:
            print(f"❌ Error loading data: {e}")
            return False
    
    def build_model(self):
        """Build the VAE model"""
        input_dim = self.dataset.features.shape[1]
        
        self.model = NetworkVAE(
            input_dim=input_dim,
            hidden_dim=self.hidden_dim,
            latent_dim=self.latent_dim
        ).to(self.device)
        
        print(f"🏗️  Built VAE model:")
        print(f"   Input dim: {input_dim}")
        print(f"   Hidden dim: {self.hidden_dim}")
        print(f"   Latent dim: {self.latent_dim}")
        print(f"   Parameters: {sum(p.numel() for p in self.model.parameters()):,}")
    
    def vae_loss_function(self, recon_x, x, mu, logvar):
        """VAE loss function combining reconstruction and KL divergence"""
        # Reconstruction loss (MSE)
        recon_loss = F.mse_loss(recon_x, x, reduction='sum')
        
        # KL divergence loss
        kl_loss = -0.5 * torch.sum(1 + logvar - mu.pow(2) - logvar.exp())
        
        return recon_loss + kl_loss, recon_loss, kl_loss
    
    def train_epoch(self, optimizer):
        """Train for one epoch"""
        self.model.train()
        train_loss = 0
        recon_loss_total = 0
        kl_loss_total = 0
        
        for batch_idx, data in enumerate(self.train_loader):
            data = data.to(self.device)
            optimizer.zero_grad()
            
            recon_batch, mu, logvar = self.model(data)
            loss, recon_loss, kl_loss = self.vae_loss_function(recon_batch, data, mu, logvar)
            
            loss.backward()
            optimizer.step()
            
            train_loss += loss.item()
            recon_loss_total += recon_loss.item()
            kl_loss_total += kl_loss.item()
        
        avg_loss = train_loss / len(self.train_loader.dataset)
        avg_recon_loss = recon_loss_total / len(self.train_loader.dataset)
        avg_kl_loss = kl_loss_total / len(self.train_loader.dataset)
        
        return avg_loss, avg_recon_loss, avg_kl_loss
    
    def test_epoch(self):
        """Test for one epoch"""
        self.model.eval()
        test_loss = 0
        
        with torch.no_grad():
            for data in self.test_loader:
                data = data.to(self.device)
                recon_batch, mu, logvar = self.model(data)
                loss, _, _ = self.vae_loss_function(recon_batch, data, mu, logvar)
                test_loss += loss.item()
        
        return test_loss / len(self.test_loader.dataset)
    
    def train(self, epochs=100, learning_rate=1e-3):
        """Train the VAE model"""
        print(f"\n🎓 Starting training for {epochs} epochs...")
        
        optimizer = optim.Adam(self.model.parameters(), lr=learning_rate)
        scheduler = optim.lr_scheduler.ReduceLROnPlateau(optimizer, patience=10, factor=0.5)
        
        best_test_loss = float('inf')
        patience = 20
        patience_counter = 0
        
        for epoch in range(epochs):
            # Train
            train_loss, recon_loss, kl_loss = self.train_epoch(optimizer)
            test_loss = self.test_epoch()
            
            # Store losses
            self.train_losses.append(train_loss)
            self.reconstruction_losses.append(recon_loss)
            self.kl_losses.append(kl_loss)
            
            # Learning rate scheduling
            scheduler.step(test_loss)
            
            # Early stopping
            if test_loss < best_test_loss:
                best_test_loss = test_loss
                patience_counter = 0
                # Save best model
                self.save_model('best_network_vae.pth')
            else:
                patience_counter += 1
            
            # Print progress
            if (epoch + 1) % 10 == 0 or epoch == 0:
                print(f"Epoch {epoch+1:3d}/{epochs} | "
                      f"Train Loss: {train_loss:.4f} | "
                      f"Test Loss: {test_loss:.4f} | "
                      f"Recon: {recon_loss:.4f} | "
                      f"KL: {kl_loss:.4f}")
            
            # Early stopping
            if patience_counter >= patience:
                print(f"⏰ Early stopping at epoch {epoch+1}")
                break
        
        print(f"✅ Training completed!")
        print(f"🏆 Best test loss: {best_test_loss:.4f}")
    
    def plot_training_curves(self):
        """Plot training curves"""
        fig, axes = plt.subplots(2, 2, figsize=(15, 10))
        
        # Total loss
        axes[0, 0].plot(self.train_losses)
        axes[0, 0].set_title('Training Loss')
        axes[0, 0].set_xlabel('Epoch')
        axes[0, 0].set_ylabel('Loss')
        axes[0, 0].grid(True)
        
        # Reconstruction loss
        axes[0, 1].plot(self.reconstruction_losses)
        axes[0, 1].set_title('Reconstruction Loss')
        axes[0, 1].set_xlabel('Epoch')
        axes[0, 1].set_ylabel('MSE Loss')
        axes[0, 1].grid(True)
        
        # KL loss
        axes[1, 0].plot(self.kl_losses)
        axes[1, 0].set_title('KL Divergence Loss')
        axes[1, 0].set_xlabel('Epoch')
        axes[1, 0].set_ylabel('KL Loss')
        axes[1, 0].grid(True)
        
        # Combined view
        axes[1, 1].plot(self.train_losses, label='Total Loss')
        axes[1, 1].plot(self.reconstruction_losses, label='Reconstruction')
        axes[1, 1].plot(self.kl_losses, label='KL Divergence')
        axes[1, 1].set_title('All Losses Combined')
        axes[1, 1].set_xlabel('Epoch')
        axes[1, 1].set_ylabel('Loss')
        axes[1, 1].legend()
        axes[1, 1].grid(True)
        
        plt.tight_layout()
        plot_path = os.path.join(self.training_dir, 'training_curves.png')
        plt.savefig(plot_path, dpi=300, bbox_inches='tight')
        print(f"📊 Training curves saved to {plot_path}")
        plt.show()
    
    def analyze_latent_space(self):
        """Analyze the learned latent space"""
        print("\n🔍 Analyzing latent space...")
        
        self.model.eval()
        latent_representations = []
        
        with torch.no_grad():
            for data in self.test_loader:
                data = data.to(self.device)
                mu = self.model.get_latent_representation(data)
                latent_representations.append(mu.cpu().numpy())
        
        latent_data = np.concatenate(latent_representations, axis=0)
        
        print(f"📊 Latent space shape: {latent_data.shape}")
        print(f"📈 Latent dimensions statistics:")
        
        for i in range(min(8, latent_data.shape[1])):  # Show first 8 dimensions
            mean_val = np.mean(latent_data[:, i])
            std_val = np.std(latent_data[:, i])
            print(f"   Dim {i:2d}: μ={mean_val:6.3f}, σ={std_val:6.3f}")
        
        # Plot latent space distribution
        if latent_data.shape[1] >= 2:
            plt.figure(figsize=(12, 8))
            
            # 2D scatter plot of first two dimensions
            plt.subplot(2, 2, 1)
            plt.scatter(latent_data[:, 0], latent_data[:, 1], alpha=0.6, s=20)
            plt.xlabel('Latent Dimension 0')
            plt.ylabel('Latent Dimension 1')
            plt.title('Latent Space Visualization (First 2 Dims)')
            plt.grid(True, alpha=0.3)
            
            # Distribution of first dimension
            plt.subplot(2, 2, 2)
            plt.hist(latent_data[:, 0], bins=50, alpha=0.7)
            plt.xlabel('Latent Dimension 0')
            plt.ylabel('Frequency')
            plt.title('Distribution of Latent Dim 0')
            plt.grid(True, alpha=0.3)
            
            # Distribution of second dimension
            plt.subplot(2, 2, 3)
            plt.hist(latent_data[:, 1], bins=50, alpha=0.7)
            plt.xlabel('Latent Dimension 1')
            plt.ylabel('Frequency')
            plt.title('Distribution of Latent Dim 1')
            plt.grid(True, alpha=0.3)
            
            # Correlation heatmap of latent dimensions
            plt.subplot(2, 2, 4)
            corr_matrix = np.corrcoef(latent_data.T)
            sns.heatmap(corr_matrix, cmap='coolwarm', center=0, square=True, 
                       cbar_kws={'shrink': 0.8})
            plt.title('Latent Dimensions Correlation')
            
            plt.tight_layout()
            plot_path = os.path.join(self.training_dir, 'latent_space_analysis.png')
            plt.savefig(plot_path, dpi=300, bbox_inches='tight')
            print(f"🔍 Latent space analysis saved to {plot_path}")
            plt.show()
        
        return latent_data
    
    def compute_reconstruction_errors(self):
        """Compute reconstruction errors for anomaly detection"""
        print("\n🔧 Computing reconstruction errors...")
        
        self.model.eval()
        reconstruction_errors = []
        
        with torch.no_grad():
            for data in self.test_loader:
                data = data.to(self.device)
                recon_data, _, _ = self.model(data)
                
                # Compute MSE for each sample
                mse_per_sample = torch.mean((data - recon_data) ** 2, dim=1)
                reconstruction_errors.extend(mse_per_sample.cpu().numpy())
        
        reconstruction_errors = np.array(reconstruction_errors)
        
        print(f"📊 Reconstruction Error Statistics:")
        print(f"   Mean: {np.mean(reconstruction_errors):.6f}")
        print(f"   Std:  {np.std(reconstruction_errors):.6f}")
        print(f"   Min:  {np.min(reconstruction_errors):.6f}")
        print(f"   Max:  {np.max(reconstruction_errors):.6f}")
        
        # Plot reconstruction error distribution
        plt.figure(figsize=(12, 4))
        
        plt.subplot(1, 2, 1)
        plt.hist(reconstruction_errors, bins=50, alpha=0.7, edgecolor='black')
        plt.xlabel('Reconstruction Error (MSE)')
        plt.ylabel('Frequency')
        plt.title('Distribution of Reconstruction Errors')
        plt.grid(True, alpha=0.3)
        
        plt.subplot(1, 2, 2)
        plt.plot(sorted(reconstruction_errors))
        plt.xlabel('Sample Index (sorted)')
        plt.ylabel('Reconstruction Error')
        plt.title('Sorted Reconstruction Errors')
        plt.grid(True, alpha=0.3)
        
        # Add threshold lines
        threshold_95 = np.percentile(reconstruction_errors, 95)
        threshold_99 = np.percentile(reconstruction_errors, 99)
        
        plt.axhline(y=threshold_95, color='orange', linestyle='--', 
                   label=f'95th percentile: {threshold_95:.6f}')
        plt.axhline(y=threshold_99, color='red', linestyle='--', 
                   label=f'99th percentile: {threshold_99:.6f}')
        plt.legend()
        
        plt.tight_layout()
        plot_path = os.path.join(self.training_dir, 'reconstruction_errors.png')
        plt.savefig(plot_path, dpi=300, bbox_inches='tight')
        print(f"🔧 Reconstruction errors plot saved to {plot_path}")
        plt.show()
        
        return reconstruction_errors
    
    def save_model(self, filename='network_vae_model.pth'):
        """Save the trained model"""
        model_path = os.path.join(self.training_dir, filename)
        
        model_state = {
            'model_state_dict': self.model.state_dict(),
            'model_config': {
                'input_dim': self.model.input_dim,
                'hidden_dim': self.model.hidden_dim,
                'latent_dim': self.model.latent_dim
            },
            'scaler': self.dataset.scaler,
            'feature_names': self.dataset.get_feature_names(),
            'training_history': {
                'train_losses': self.train_losses,
                'reconstruction_losses': self.reconstruction_losses,
                'kl_losses': self.kl_losses
            },
            'training_info': {
                'training_dir': self.training_dir,
                'json_file': self.json_file,
                'timestamp': datetime.now().isoformat()
            }
        }
        
        torch.save(model_state, model_path)
        print(f"💾 Model saved to {model_path}")
    
    def load_model(self, filename='network_vae_model.pth'):
        """Load a trained model"""
        # Check if file exists in training directory first
        if not os.path.isabs(filename):  # If not absolute path
            model_path = os.path.join(self.training_dir, filename)
            if os.path.exists(model_path):
                filename = model_path
            elif not os.path.exists(filename):
                # Try to find in training directory
                model_path = os.path.join(self.training_dir, filename)
                if os.path.exists(model_path):
                    filename = model_path
                else:
                    raise FileNotFoundError(f"Model file not found: {filename} (also checked in {self.training_dir})")
        
        model_state = torch.load(filename, map_location=self.device, weights_only=False)
        
        # Rebuild model
        config = model_state['model_config']
        self.model = NetworkVAE(
            input_dim=config['input_dim'],
            hidden_dim=config['hidden_dim'],
            latent_dim=config['latent_dim']
        ).to(self.device)
        
        self.model.load_state_dict(model_state['model_state_dict'])
        
        # Restore training history
        if 'training_history' in model_state:
            history = model_state['training_history']
            self.train_losses = history['train_losses']
            self.reconstruction_losses = history['reconstruction_losses']
            self.kl_losses = history['kl_losses']
        
        print(f"📥 Model loaded from {filename}")
        return model_state
    
    def save_training_stats(self):
        """Save training statistics to JSON file"""
        stats = {
            'training_config': {
                'json_file': self.json_file,
                'hidden_dim': self.hidden_dim,
                'latent_dim': self.latent_dim,
                'device': str(self.device)
            },
            'dataset_info': {
                'total_samples': len(self.dataset) if self.dataset else 0,
                'feature_count': self.dataset.features.shape[1] if self.dataset else 0,
                'feature_names': self.dataset.get_feature_names() if self.dataset else []
            },
            'training_history': {
                'epochs_trained': len(self.train_losses),
                'final_train_loss': self.train_losses[-1] if self.train_losses else None,
                'best_train_loss': min(self.train_losses) if self.train_losses else None,
                'final_reconstruction_loss': self.reconstruction_losses[-1] if self.reconstruction_losses else None,
                'final_kl_loss': self.kl_losses[-1] if self.kl_losses else None,
                'train_losses': self.train_losses,
                'reconstruction_losses': self.reconstruction_losses,
                'kl_losses': self.kl_losses
            },
            'model_info': {
                'total_parameters': sum(p.numel() for p in self.model.parameters()) if self.model else 0,
                'trainable_parameters': sum(p.numel() for p in self.model.parameters() if p.requires_grad) if self.model else 0
            },
            'timestamp': datetime.now().isoformat()
        }
        
        stats_path = os.path.join(self.training_dir, 'training_stats.json')
        with open(stats_path, 'w') as f:
            json.dump(stats, f, indent=2)
        
        print(f"📈 Training statistics saved to {stats_path}")
        return stats_path
    
    def detect_anomalies(self, new_data, threshold_percentile=95):
        """Detect anomalies in new data using reconstruction error"""
        if self.model is None:
            print("❌ No model loaded!")
            return None
        
        # Prepare new data
        new_dataset = NetworkTrafficDataset(new_data, 
                                          scaler=self.dataset.scaler, 
                                          fit_scaler=False)
        new_loader = DataLoader(new_dataset, batch_size=32, shuffle=False)
        
        # Compute reconstruction errors
        self.model.eval()
        reconstruction_errors = []
        
        with torch.no_grad():
            for data in new_loader:
                data = data.to(self.device)
                recon_data, _, _ = self.model(data)
                mse_per_sample = torch.mean((data - recon_data) ** 2, dim=1)
                reconstruction_errors.extend(mse_per_sample.cpu().numpy())
        
        # Determine threshold (can be set from training data)
        threshold = np.percentile(reconstruction_errors, threshold_percentile)
        anomalies = np.array(reconstruction_errors) > threshold
        
        print(f"🚨 Anomaly Detection Results:")
        print(f"   Total packets: {len(reconstruction_errors)}")
        print(f"   Anomalies detected: {np.sum(anomalies)}")
        print(f"   Anomaly rate: {np.mean(anomalies)*100:.2f}%")
        
        return reconstruction_errors, anomalies

def main():
    """Main training script"""
    print("🌐 Network Traffic VAE Training")
    print("="*50)
    
    # Initialize trainer with training directory
    trainer = NetworkVAETrainer(
        json_file='normal.json',
        hidden_dim=128,
        latent_dim=32,
        training_dir='vae_training'
    )
    
    # Load and prepare data
    if not trainer.load_data():
        print("❌ Failed to load data. Please check if normal.json exists.")
        return
    
    # Build model
    trainer.build_model()
    
    # Train model
    print(f"\n🎓 Starting training...")
    trainer.train(epochs=100, learning_rate=1e-3)
    
    # Analysis and visualization
    print(f"\n📊 Generating analysis plots...")
    trainer.plot_training_curves()
    trainer.analyze_latent_space()
    trainer.compute_reconstruction_errors()
    
    # Save final model and statistics
    print(f"\n💾 Saving final results...")
    trainer.save_model('final_network_vae.pth')
    trainer.save_training_stats()
    
    print("\n✅ Training pipeline completed!")
    print(f"\n� All files saved to: {trainer.training_dir}/")
    print("�📝 Files created:")
    print(f"   - {trainer.training_dir}/final_network_vae.pth (final trained model)")
    print(f"   - {trainer.training_dir}/best_network_vae.pth (best model during training)")
    print(f"   - {trainer.training_dir}/training_curves.png (loss curves)")
    print(f"   - {trainer.training_dir}/latent_space_analysis.png (latent space visualization)")
    print(f"   - {trainer.training_dir}/reconstruction_errors.png (error distribution)")
    print(f"   - {trainer.training_dir}/training_stats.json (detailed statistics)")
    
    print(f"\n💡 Usage for anomaly detection:")
    print(f"   trainer = NetworkVAETrainer(training_dir='vae_training')")
    print(f"   trainer.load_data()  # Load your data first")
    print(f"   trainer.load_model('final_network_vae.pth')")
    print(f"   errors, anomalies = trainer.detect_anomalies(new_data)")

if __name__ == "__main__":
    main()