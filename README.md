# Network Traffic VAE Analysis System

## 📁 Folder Structure

```
traffic_cap/
├── vae_training/                    # 🎓 Training outputs directory
│   ├── final_network_vae.pth        # Final trained model
│   ├── best_network_vae.pth         # Best model during training
│   ├── training_curves.png          # Training loss visualization
│   ├── latent_space_analysis.png    # Latent space plots
│   ├── reconstruction_errors.png    # Error distribution plots
│   ├── training_stats.json          # Detailed training statistics
│   └── training_summary.json        # Training completion summary
├── templates/                       # 🌐 Web dashboard templates
│   └── dashboard.html              # Main dashboard interface
├── normal.json                      # 📊 Input packet data
├── train_VAE_model.py              # 🤖 VAE training script
├── train_workflow.py               # 🔄 Training workflow manager
├── test_model.py                   # 🌐 Web dashboard application
├── format_packets.py               # 📋 Packet formatter utility
├── run_vae_training.bat            # 🖥️ Windows training launcher
├── run_dashboard.bat               # 🌐 Dashboard launcher
├── requirements_web.txt            # 📦 Python dependencies
└── README_VAE.md                   # 📖 This file
```

## 🚀 Quick Start

### 1. Train the VAE Model
```bash
# Option A: Interactive menu
run_vae_training.bat

# Option B: Direct training
python train_workflow.py train

# Option C: Manual training
python train_VAE_model.py
```

### 2. Check Training Status
```bash
python train_workflow.py status
```

### 3. Run Web Dashboard
```bash
python test_model.py
# Then open: http://localhost:5000
```

## 🎯 Training Workflow

### Automated Training Pipeline
The `train_workflow.py` script provides a complete automated training pipeline:

1. **Environment Setup**: Creates `vae_training/` directory
2. **Data Backup**: Creates timestamped backup of `normal.json`
3. **Model Training**: Trains VAE with early stopping and learning rate scheduling
4. **Analysis Generation**: Creates visualization plots and statistics
5. **Model Persistence**: Saves trained models and metadata
6. **Summary Report**: Generates completion summary

### Training Outputs
All training artifacts are saved to the `vae_training/` folder:

- **Models**: `final_network_vae.pth`, `best_network_vae.pth`
- **Visualizations**: Training curves, latent space, error distributions
- **Statistics**: Complete training metrics and model information
- **Metadata**: Training configuration and timestamps

## 🔧 Usage Examples

### Training Commands
```bash
# Complete training pipeline
python train_workflow.py train

# Check if training is complete
python train_workflow.py status  

# Clean and restart
python train_workflow.py clean
```

### Loading Trained Models
```python
from train_VAE_model import NetworkVAETrainer

# Initialize with training directory
trainer = NetworkVAETrainer(training_dir='vae_training')
trainer.load_data()

# Load best trained model
trainer.load_model('final_network_vae.pth')

# Detect anomalies
errors, anomalies = trainer.detect_anomalies(new_data)
```

### Web Dashboard
```python
# Runs automatically, but you can also:
python test_model.py
# Access at: http://localhost:5000
```

## 📊 Training Configuration

### Default Parameters
- **Hidden Dimension**: 128 neurons
- **Latent Dimension**: 32 neurons  
- **Learning Rate**: 0.001
- **Batch Size**: 32
- **Max Epochs**: 100
- **Early Stopping**: 20 epochs patience

### Model Architecture
```
Input (43 features) → Encoder (256→128) → Latent (32) → Decoder (128→256) → Output (43)
```

## 🌐 Web Dashboard Features

### Real-time Analysis
- **Statistics Dashboard**: Packet counts, anomaly rates, model metrics
- **Interactive Charts**: Plotly-based visualizations with zoom/pan
- **Sample Analysis**: Detailed inspection of 5 sample packets
- **Model Performance**: Reconstruction error distributions and thresholds

### Smart Model Loading
The dashboard automatically:
1. Looks for trained models in `vae_training/`
2. Falls back to current directory
3. Creates demo analysis if no model found

## 🛠️ Troubleshooting

### Common Issues

**No trained model found**
```bash
# Train a model first
python train_workflow.py train
```

**Dashboard won't load**
```bash
# Install dependencies
pip install -r requirements_web.txt

# Check if normal.json exists
dir normal.json
```

**Training fails**
```bash
# Check data file
python -c "import json; print(json.load(open('normal.json')).keys())"

# Clean and retry
python train_workflow.py clean
python train_workflow.py train
```

## 📈 Performance Monitoring

### Training Statistics
The system tracks:
- Training/validation losses
- Reconstruction errors
- KL divergence
- Learning rate changes
- Early stopping triggers

### Model Evaluation
Automatic generation of:
- Loss curves over training epochs
- Latent space 2D projections  
- Reconstruction error histograms
- Anomaly detection thresholds

## 🔒 Security Considerations

### Anomaly Detection
- **95th Percentile**: Standard anomaly threshold
- **99th Percentile**: High-confidence anomaly threshold
- **Reconstruction Error**: MSE-based anomaly scoring
- **Latent Analysis**: Pattern deviation detection

This organized structure ensures clean separation between training artifacts and application code, making it easier to manage, version, and deploy the VAE-based network anomaly detection system.
