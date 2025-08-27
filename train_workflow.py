#!/usr/bin/env python3
"""
VAE Training Workflow Manager
Manages the complete training pipeline for the Network Traffic VAE
"""

import os
import json
import shutil
from datetime import datetime

def setup_training_environment():
    """Set up the training environment"""
    training_dir = 'vae_training'
    
    # Create training directory
    os.makedirs(training_dir, exist_ok=True)
    print(f"✅ Training directory created: {training_dir}")
    
    # Check if data file exists
    if not os.path.exists('normal.json'):
        print("❌ normal.json not found! Please ensure your packet data is available.")
        return False
    
    # Create a backup of the data file in training directory
    backup_path = os.path.join(training_dir, f'normal_backup_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json')
    shutil.copy2('normal.json', backup_path)
    print(f"💾 Data backup created: {backup_path}")
    
    return True

def run_training():
    """Run the complete training pipeline"""
    print("🌐 VAE Training Workflow Manager")
    print("="*50)
    
    # Setup environment
    if not setup_training_environment():
        return False
    
    try:
        # Import and run training
        from train_VAE_model import NetworkVAETrainer
        
        # Initialize trainer with training directory
        trainer = NetworkVAETrainer(
            json_file='normal.json',
            hidden_dim=128,
            latent_dim=32,
            training_dir='vae_training'
        )
        
        # Load data
        print("\n📂 Loading training data...")
        if not trainer.load_data():
            print("❌ Failed to load training data")
            return False
        
        # Build model
        print("\n🏗️ Building VAE model...")
        trainer.build_model()
        
        # Train model
        print(f"\n🎓 Starting training process...")
        trainer.train(epochs=100, learning_rate=1e-3)
        
        # Generate analysis
        print(f"\n📊 Generating analysis and visualizations...")
        trainer.plot_training_curves()
        trainer.analyze_latent_space()
        trainer.compute_reconstruction_errors()
        
        # Save everything
        print(f"\n💾 Saving final results...")
        trainer.save_model('final_network_vae.pth')
        trainer.save_training_stats()
        
        # Generate summary report
        create_training_summary(trainer)
        
        print("\n✅ Training pipeline completed successfully!")
        print(f"\n📁 All files saved to: vae_training/")
        
        return True
        
    except Exception as e:
        print(f"❌ Training failed: {e}")
        import traceback
        traceback.print_exc()
        return False

def create_training_summary(trainer):
    """Create a training summary report"""
    summary = {
        'training_completed': True,
        'timestamp': datetime.now().isoformat(),
        'model_info': {
            'architecture': 'Variational Autoencoder',
            'input_dim': trainer.model.input_dim if trainer.model else None,
            'hidden_dim': trainer.hidden_dim,
            'latent_dim': trainer.latent_dim,
            'total_parameters': sum(p.numel() for p in trainer.model.parameters()) if trainer.model else 0
        },
        'training_results': {
            'epochs_completed': len(trainer.train_losses),
            'final_train_loss': trainer.train_losses[-1] if trainer.train_losses else None,
            'best_train_loss': min(trainer.train_losses) if trainer.train_losses else None,
        },
        'files_generated': [
            'final_network_vae.pth',
            'best_network_vae.pth',
            'training_curves.png',
            'latent_space_analysis.png',
            'reconstruction_errors.png',
            'training_stats.json',
            'training_summary.json'
        ],
        'usage_instructions': {
            'load_model': "trainer = NetworkVAETrainer(training_dir='vae_training'); trainer.load_model('final_network_vae.pth')",
            'detect_anomalies': "errors, anomalies = trainer.detect_anomalies(new_data)",
            'dashboard': "python test_model.py to run web dashboard"
        }
    }
    
    summary_path = os.path.join('vae_training', 'training_summary.json')
    with open(summary_path, 'w') as f:
        json.dump(summary, f, indent=2)
    
    print(f"📋 Training summary saved to {summary_path}")

def check_training_status():
    """Check the status of training files"""
    training_dir = 'vae_training'
    
    if not os.path.exists(training_dir):
        print(f"❌ Training directory '{training_dir}' not found")
        return False
    
    print(f"📁 Training Directory Status: {training_dir}")
    print("-" * 40)
    
    expected_files = [
        'final_network_vae.pth',
        'best_network_vae.pth',
        'training_curves.png',
        'latent_space_analysis.png',
        'reconstruction_errors.png',
        'training_stats.json'
    ]
    
    all_files_present = True
    for file in expected_files:
        file_path = os.path.join(training_dir, file)
        if os.path.exists(file_path):
            size = os.path.getsize(file_path)
            print(f"✅ {file} ({size:,} bytes)")
        else:
            print(f"❌ {file} (missing)")
            all_files_present = False
    
    if all_files_present:
        print(f"\n✅ Training appears complete! All expected files found.")
        
        # Load training stats if available
        stats_file = os.path.join(training_dir, 'training_stats.json')
        if os.path.exists(stats_file):
            with open(stats_file, 'r') as f:
                stats = json.load(f)
            
            print(f"\n📊 Training Statistics:")
            training_history = stats.get('training_history', {})
            print(f"   Epochs trained: {training_history.get('epochs_trained', 'Unknown')}")
            print(f"   Final train loss: {training_history.get('final_train_loss', 'Unknown')}")
            print(f"   Dataset samples: {stats.get('dataset_info', {}).get('total_samples', 'Unknown')}")
        
        return True
    else:
        print(f"\n⚠️ Training incomplete. Run: python train_workflow.py")
        return False

def main():
    """Main function"""
    import sys
    
    if len(sys.argv) > 1:
        if sys.argv[1] == 'status':
            check_training_status()
        elif sys.argv[1] == 'train':
            run_training()
        elif sys.argv[1] == 'clean':
            # Clean training directory
            if os.path.exists('vae_training'):
                shutil.rmtree('vae_training')
                print("🧹 Cleaned training directory")
            else:
                print("❌ Training directory not found")
        else:
            print("Usage: python train_workflow.py [status|train|clean]")
    else:
        # Default: run training
        run_training()

if __name__ == "__main__":
    main()
