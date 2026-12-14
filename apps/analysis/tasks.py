import logging
import numpy as np
from celery import shared_task
from django.utils import timezone
from django.db import transaction
from pathlib import Path
logger = logging.getLogger(__name__)


@shared_task
def extract_features_batch(log_file_id: str):
    """
    Extract features for all sessions from a log file
    """
    from apps.collector.models import RawLogFile
    from apps.analysis.models import Session, SessionFeatures, FlowFeatures
    from apps.analysis.feature_extractor import FeatureExtractor
    
    try:
        log_file = RawLogFile.objects.get(id=log_file_id)
    except RawLogFile.DoesNotExist:
        logger.error(f"Log file not found: {log_file_id}")
        return {'status': 'error', 'message': 'Log file not found'}
    
    logger.info(f"Extracting features for log file: {log_file_id}")
    
    extractor = FeatureExtractor()
    features_created = 0
    flows_created = 0
    
    # Get sessions created from this log file's connections
    sessions = Session.objects.filter(
        connections__log_file=log_file
    ).distinct().prefetch_related('connections')
    
    for session in sessions:
        # Skip if features already exist
        if SessionFeatures.objects.filter(session=session).exists():
            continue
        
        try:
            connections = session.connections.all()
            
            # Extract session features
            with transaction.atomic():
                features = extractor.extract_session_features(session, connections)
                features.save()
                features_created += 1
                
                # Extract flow features for each connection
                for conn in connections[:100]:  # Limit per session
                    if not FlowFeatures.objects.filter(connection=conn).exists():
                        flow = extractor.extract_flow_features(conn, session)
                        flow.save()
                        flows_created += 1
                        
        except Exception as e:
            logger.error(f"Error extracting features for session {session.session_id}: {e}")
            continue
    
    logger.info(f"Features extracted: {features_created} sessions, {flows_created} flows")
    
    # Trigger ML inference
    run_inference_batch.delay(log_file_id)
    
    return {
        'status': 'success',
        'log_file_id': log_file_id,
        'features_created': features_created,
        'flows_created': flows_created,
        'extractor_stats': extractor.get_stats()
    }

def _format_top_features(contributing_factors, features):
    """Format top features for frontend consumption"""
    formatted = []
    
    for factor in contributing_factors:
        if isinstance(factor, dict):
            name = factor.get('feature', factor.get('name', 'Unknown'))
            importance = factor.get('score', factor.get('importance', 0.0))
            
            # Get actual value from session features
            value = 0.0
            if hasattr(features, name):
                value = getattr(features, name, 0.0)
            
            formatted.append({
                'name': name,
                'importance': float(importance),
                'value': float(value)
            })
    
    return formatted

@shared_task
def run_inference_batch(log_file_id: str):
    """
    Run ML inference on sessions from a log file
    Implements FR-11: Near-real-time pipeline for inference
    """
    from apps.collector.models import RawLogFile
    from apps.analysis.models import Session, SessionFeatures
    from apps.analysis.ml_engine import MLModelManager, AnomalyDetector
    from apps.analysis.risk_scorer import RiskScorer
    from apps.detection.models import MLModel, DetectionResult
    from apps.detection.alert_manager import AlertManager
    from django.conf import settings
    import os
    
    try:
        log_file = RawLogFile.objects.get(id=log_file_id)
    except RawLogFile.DoesNotExist:
        logger.error(f"Log file not found: {log_file_id}")
        return {'status': 'error', 'message': 'Log file not found'}
    
    logger.info(f"Running inference for log file: {log_file_id}")
    
    # Get or create default model
    default_model = MLModel.objects.filter(is_default=True, status='ACTIVE').first()
    
    if not default_model:
        # Create a new model if none exists
        logger.warning("No active default model found, creating new model")
        default_model = _create_and_train_model(log_file_id)
        
        if not default_model:
            return {'status': 'skipped', 'message': 'Could not create model'}
    
    # Load model
    ml_manager = MLModelManager()
    model_id = str(default_model.id)
    
    if not ml_manager.is_loaded(model_id):
        try:
            if default_model.model_file and os.path.exists(default_model.model_file.path):
                ml_manager.load_model(model_id, default_model.model_file.path)
            else:
                # Train model with current data
                logger.info("Training new model...")
                _train_model_with_sessions(default_model)
                
                if default_model.model_file:
                    ml_manager.load_model(model_id, default_model.model_file.path)
                else:
                    return {'status': 'error', 'message': 'Model training failed'}
        except Exception as e:
            logger.error(f"Failed to load model: {e}")
            return {'status': 'error', 'message': f'Failed to load model: {e}'}
    
    # Initialize scorers
    risk_scorer = RiskScorer()
    alert_manager = AlertManager()
    
    # Get sessions with features
    sessions = Session.objects.filter(
        connections__log_file=log_file,
        features__isnull=False,
        risk_score__isnull=True  # Only process unscored sessions
    ).distinct().select_related('features')
    
    results_created = 0
    alerts_created = 0
    batch_id = f"batch_{log_file_id}_{timezone.now().strftime('%Y%m%d_%H%M%S')}"
    
    model = ml_manager.get_model(model_id)
    
    for session in sessions:
        try:
            # Get feature vector
            feature_vector = session.features.feature_vector
            
            if not feature_vector:
                continue
            
            # Run inference
            X = np.array([feature_vector])
            predictions, _ = model.predict(X)
            anomaly_proba = model.predict_proba(X)
            
            anomaly_score = float(anomaly_proba[0])
            prediction = 'anomaly' if predictions[0] == -1 else 'normal'
            
            # Calculate risk score
            features_dict = {
                'duration_seconds': session.features.duration_seconds,
                'total_bytes': session.features.total_bytes,
                'total_packets': session.features.total_packets,
                'bytes_per_second': session.features.bytes_per_second,
                'upload_download_ratio': session.features.upload_download_ratio,
                'unique_dest_ips': session.features.unique_dest_ips,
                'unique_dest_ports': session.features.unique_dest_ports,
                'successful_connections': session.features.successful_connections,
                'failed_connections': session.features.failed_connections,
                'success_ratio': session.features.success_ratio,
                'connection_rate': session.features.connection_rate,
                'time_of_day': session.features.time_of_day,
                'ssh_count': session.features.ssh_count,
            }
            
            risk_assessment = risk_scorer.calculate_risk_score(
                anomaly_score=anomaly_score,
                features=features_dict
            )
            
            # Update session risk score
            session.risk_score = risk_assessment.risk_score
            session.save(update_fields=['risk_score', 'updated_at'])
            
            # Create or update detection result
            detection_result, created = DetectionResult.objects.update_or_create(
                model=default_model,
                session=session,
                defaults={
                    'anomaly_score': anomaly_score,
                    'risk_score': risk_assessment.risk_score,
                    'confidence': risk_assessment.confidence,
                    'prediction': prediction,
                    'top_features': _format_top_features(
                        risk_assessment.contributing_factors[:5],
                        session.features
                    ),
                    'batch_id': batch_id,
                }
            )
            results_created += 1
            
            # Generate alert if needed
            alert = alert_manager.create_alert(
                detection_result=detection_result,
                risk_assessment=risk_assessment,
                session=session
            )
            
            if alert:
                alerts_created += 1
                
        except Exception as e:
            logger.error(f"Error processing session {session.session_id}: {e}")
            continue
    
    logger.info(f"Inference complete: {results_created} results, {alerts_created} alerts")
    
    return {
        'status': 'success',
        'results_created': results_created,
        'alerts_created': alerts_created,
        'batch_id': batch_id,
    }


def _create_and_train_model(log_file_id: str):
    """Create and train a new model"""
    from apps.detection.models import MLModel
    
    model = MLModel.objects.create(
        name='Auto-Generated Detector',
        version=f'v{timezone.now().strftime("%Y%m%d_%H%M%S")}',
        model_type='ISOLATION_FOREST',
        description='Automatically generated anomaly detection model',
        status='TRAINING',
        is_default=True,
        hyperparameters={
            'n_estimators': 100,
            'contamination': 0.1,
            'max_samples': 'auto',
        }
    )
    
    success = _train_model_with_sessions(model)
    
    if success:
        return model
    else:
        model.delete()
        return None


def _train_model_with_sessions(model):
    """Train model with existing session features"""
    from apps.analysis.models import SessionFeatures
    from apps.analysis.ml_engine import AnomalyDetector
    from apps.analysis.feature_extractor import FeatureExtractor
    from django.conf import settings
    import os
    
    # Get training data
    features_qs = SessionFeatures.objects.filter(feature_vector__isnull=False)
    
    if features_qs.count() < 10:
        logger.warning("Not enough training data")
        model.status = 'FAILED'
        model.save()
        return False
    
    # Build feature matrix
    X = np.array([f.feature_vector for f in features_qs])
    feature_names = features_qs.first().feature_names
    
    logger.info(f"Training model with {X.shape[0]} samples, {X.shape[1]} features")
    
    try:
        # Initialize and train
        detector = AnomalyDetector(model_type='isolation_forest')
        detector.initialize_model(**model.hyperparameters)
        metrics = detector.fit(X, feature_names=feature_names)
        
        # Save model
        model_dir = Path(settings.ML_MODEL_PATH)
        model_path = model_dir / f'{model.name}_{model.version}.pkl'
        detector.save_model(model_path)
        
        # Update model record
        model.model_file = str(model_path)
        model.training_samples = metrics['training_samples']
        model.feature_names = list(feature_names) if feature_names else []
        model.status = 'ACTIVE'
        model.training_completed_at = timezone.now()
        model.save()
        
        logger.info(f"Model trained successfully: {metrics}")
        return True
        
    except Exception as e:
        logger.error(f"Model training failed: {e}")
        model.status = 'FAILED'
        model.save()
        return False


@shared_task
def train_model(model_id: str, training_params: dict = None):
    """
    Train or retrain an ML model
    """
    from apps.detection.models import MLModel
    from apps.analysis.models import SessionFeatures
    from apps.analysis.ml_engine import AnomalyDetector, SupervisedClassifier
    from django.conf import settings
    
    try:
        model_record = MLModel.objects.get(id=model_id)
    except MLModel.DoesNotExist:
        return {'status': 'error', 'message': 'Model not found'}
    
    logger.info(f"Training model: {model_record.name} v{model_record.version}")
    
    model_record.status = 'TRAINING'
    model_record.save()
    
    try:
        # Get training data
        features_qs = SessionFeatures.objects.filter(feature_vector__isnull=False)
        
        if features_qs.count() < 10:
            raise ValueError("Not enough training data (minimum 10 samples)")
        
        X = np.array([f.feature_vector for f in features_qs])
        feature_names = features_qs.first().feature_names
        
        logger.info(f"Training with {X.shape[0]} samples, {X.shape[1]} features")
        
        # Initialize and train
        params = training_params or model_record.hyperparameters
        
        if model_record.model_type in ['ISOLATION_FOREST', 'ONE_CLASS_SVM']:
            detector = AnomalyDetector(model_type=model_record.model_type.lower())
            detector.initialize_model(**params)
            metrics = detector.fit(X, feature_names=feature_names)
        else:
            # Supervised - need labels
            labels = np.array([
                f.session.label for f in features_qs
            ])
            
            classifier = SupervisedClassifier(model_type=model_record.model_type.lower())
            classifier.initialize_model(**params)
            metrics = classifier.fit(X, labels, feature_names=feature_names)
            detector = classifier
        
        # Save model
        model_dir = Path(settings.ML_MODEL_PATH)
        model_path = model_dir / f'{model_record.name}_{model_record.version}.pkl'
        detector.save_model(model_path)
        
        # Update record
        model_record.model_file = str(model_path)
        model_record.training_samples = metrics.get('training_samples', 0)
        model_record.feature_names = list(feature_names) if feature_names else []
        model_record.accuracy = metrics.get('accuracy')
        model_record.precision = metrics.get('precision')
        model_record.recall = metrics.get('recall')
        model_record.f1_score = metrics.get('f1_score')
        model_record.auc_roc = metrics.get('auc_roc')
        model_record.status = 'ACTIVE'
        model_record.training_completed_at = timezone.now()
        model_record.save()
        
        logger.info(f"Model training complete: {metrics}")
        
        return {
            'status': 'success',
            'model_id': str(model_record.id),
            'metrics': metrics
        }
        
    except Exception as e:
        logger.error(f"Model training failed: {e}")
        model_record.status = 'FAILED'
        model_record.save()
        return {'status': 'error', 'message': str(e)}