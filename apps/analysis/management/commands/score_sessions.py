"""
Management command to run ML inference on all unscored sessions
Usage: python manage.py score_sessions
       python manage.py score_sessions --all
"""
import logging
import numpy as np
import os
from django.core.management.base import BaseCommand
from django.utils import timezone

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = 'Run ML inference on sessions and generate alerts'
    
    def add_arguments(self, parser):
        parser.add_argument(
            '--all',
            action='store_true',
            help='Re-score all sessions, not just unscored ones'
        )
        parser.add_argument(
            '--threshold',
            type=float,
            default=0.3,
            help='Alert threshold (default: 0.7)'
        )
        parser.add_argument(
            '--skip-synthetic',
            action='store_true',
            help='Skip synthetic/external sessions'
        )
    
    def handle(self, *args, **options):
        from apps.analysis.models import Session, SessionFeatures
        from apps.analysis.ml_engine import AnomalyDetector
        from apps.analysis.risk_scorer import RiskScorer
        from apps.detection.models import MLModel, DetectionResult, Alert
        from apps.detection.alert_manager import AlertManager
        from django.conf import settings
        
        self.stdout.write('\n' + '='*60)
        self.stdout.write('Running ML Inference on Sessions')
        self.stdout.write('='*60 + '\n')
        
        # Get active model
        model_record = MLModel.objects.filter(
            is_default=True,
            status='ACTIVE'
        ).first()
        
        if not model_record:
            self.stdout.write(self.style.ERROR(
                '✗ No active model found!'
                '\nRun: python manage.py train_model --generate-synthetic'
            ))
            return
        
        self.stdout.write(f'Model: {model_record.name} v{model_record.version}')
        
        # Resolve model file path
        model_path = self._resolve_model_path(model_record, settings)
        
        if not model_path:
            return
        
        self.stdout.write(f'Model file: {model_path}')
        
        # Load model
        try:
            detector = AnomalyDetector()
            detector.load_model(model_path)
            self.stdout.write(self.style.SUCCESS('✓ Model loaded'))
        except Exception as e:
            self.stdout.write(self.style.ERROR(f'✗ Failed to load model: {e}'))
            return
        
        # Get sessions to score
        sessions = self._get_sessions(options)
        total = sessions.count()
        
        self.stdout.write(f'Sessions to score: {total}')
        
        if total == 0:
            self.stdout.write(self.style.WARNING(
                'No sessions to score!'
                '\nUpload conn.log files or run: python manage.py train_model --generate-synthetic'
            ))
            return
        
        # Initialize
        risk_scorer = RiskScorer()
        alert_manager = AlertManager()
        alert_manager.alert_threshold = options['threshold']
        
        scored = 0
        alerts_created = 0
        errors = 0
        
        self.stdout.write(f'\nScoring {total} sessions...\n')
        
        for session in sessions:
            try:
                result = self._score_session(
                    session, detector, model_record,
                    risk_scorer, alert_manager, options
                )
                
                if result:
                    scored += 1
                    if result.get('alert_created'):
                        alerts_created += 1
                
            except Exception as e:
                self.stdout.write(self.style.ERROR(
                    f'  ✗ Error scoring {session.session_id[:20]}: {e}'
                ))
                logger.exception(f'Scoring error: {e}')
                errors += 1
        
        # Summary
        self.stdout.write('\n' + '='*60)
        self.stdout.write(self.style.SUCCESS('Inference Complete!'))
        self.stdout.write('='*60)
        self.stdout.write(f'  Scored:        {scored}')
        self.stdout.write(f'  Alerts:        {alerts_created}')
        self.stdout.write(f'  Errors:        {errors}')
        
        if alerts_created > 0:
            self.stdout.write(self.style.WARNING(
                f'\n⚠  {alerts_created} alert(s) generated!'
            ))
            self._show_alert_summary()
        else:
            self.stdout.write(
                f'\nNo alerts generated (threshold: {options["threshold"]})'
            )
            self.stdout.write(
                'Try lowering threshold: --threshold 0.5'
            )
        
        self.stdout.write('')
    
    def _resolve_model_path(self, model_record, settings):
        """
        Resolve the actual file path of the model
        Handles both MEDIA_ROOT paths and absolute paths
        """
        
        if not model_record.model_file:
            self.stdout.write(self.style.ERROR('✗ No model file path stored'))
            return None
        
        # Try 1: Use Django's FileField path (MEDIA_ROOT + relative)
        try:
            media_path = model_record.model_file.path
            if os.path.exists(media_path):
                return media_path
            else:
                self.stdout.write(f'  Not found at MEDIA path: {media_path}')
        except Exception as e:
            self.stdout.write(f'  MEDIA path error: {e}')
        
        # Try 2: Use the stored name as absolute path
        stored_name = model_record.model_file.name
        if os.path.exists(stored_name):
            return stored_name
        
        # Try 3: Search in common locations
        filename = os.path.basename(stored_name)
        search_paths = [
            os.path.join(settings.MEDIA_ROOT, 'ml_models', filename),
            os.path.join(settings.BASE_DIR, 'ml_models', 'trained', filename),
            os.path.join(settings.BASE_DIR, 'media', 'ml_models', filename),
            os.path.join('/tmp', filename),
        ]
        
        self.stdout.write(f'  Searching for: {filename}')
        
        for path in search_paths:
            if os.path.exists(path):
                self.stdout.write(self.style.SUCCESS(f'  Found at: {path}'))
                
                # Update the database record with correct path
                relative_path = os.path.relpath(path, settings.MEDIA_ROOT)
                model_record.model_file = relative_path
                model_record.save()
                
                return path
        
        # Try 4: Search recursively
        self.stdout.write('  Searching recursively...')
        for search_dir in [settings.MEDIA_ROOT, settings.BASE_DIR]:
            for root, dirs, files in os.walk(str(search_dir)):
                if filename in files:
                    found_path = os.path.join(root, filename)
                    self.stdout.write(self.style.SUCCESS(f'  Found at: {found_path}'))
                    
                    # Update record
                    try:
                        relative_path = os.path.relpath(found_path, settings.MEDIA_ROOT)
                        model_record.model_file = relative_path
                        model_record.save()
                    except Exception:
                        pass
                    
                    return found_path
        
        self.stdout.write(self.style.ERROR(
            f'✗ Model file not found: {filename}'
            f'\nRun: python manage.py train_model --generate-synthetic --force'
        ))
        return None
    
    def _get_sessions(self, options):
        """Get sessions to score"""
        from apps.analysis.models import Session
        
        # Base queryset: only sessions with features
        sessions = Session.objects.filter(features__isnull=False)
        
        # Skip synthetic if requested
        if options.get('skip_synthetic'):
            sessions = sessions.exclude(
                metadata__is_external=True
            ).exclude(
                session_id__startswith='synthetic_'
            ).exclude(
                session_id__startswith='ext_'
            )
        
        # Only unscored if not --all
        if not options.get('all'):
            sessions = sessions.filter(risk_score__isnull=True)
        
        return sessions.select_related('features')
    
    def _score_session(
        self,
        session,
        detector,
        model_record,
        risk_scorer,
        alert_manager,
        options
    ):
        """Score a single session"""
        from apps.detection.models import DetectionResult, Alert
        
        features = session.features
        
        if not features.feature_vector:
            return None
        
        # Run prediction
        X = np.array([features.feature_vector])
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        
        predictions, raw_scores = detector.predict(X)
        anomaly_proba = detector.predict_proba(X)
        
        anomaly_score = float(anomaly_proba[0])
        prediction = 'anomaly' if predictions[0] == -1 else 'normal'
        
        # Build features dict for risk scorer
        features_dict = {
            'duration_seconds': features.duration_seconds,
            'time_of_day': features.time_of_day,
            'total_bytes': features.total_bytes,
            'total_packets': features.total_packets,
            'bytes_per_second': features.bytes_per_second,
            'upload_download_ratio': features.upload_download_ratio,
            'unique_dest_ips': features.unique_dest_ips,
            'unique_dest_ports': features.unique_dest_ports,
            'successful_connections': features.successful_connections,
            'failed_connections': features.failed_connections,
            'success_ratio': features.success_ratio,
            'connection_rate': features.connection_rate,
            'ssh_count': features.ssh_count,
        }
        
        # Calculate risk score
        risk_assessment = risk_scorer.calculate_risk_score(
            anomaly_score=anomaly_score,
            features=features_dict
        )
        
        # Update session
        session.risk_score = risk_assessment.risk_score
        session.save(update_fields=['risk_score', 'updated_at'])
        
        # Create or update detection result
        detection_result, _ = DetectionResult.objects.update_or_create(
            session=session,
            model=model_record,
            defaults={
                'anomaly_score': anomaly_score,
                'risk_score': risk_assessment.risk_score,
                'confidence': risk_assessment.confidence,
                'prediction': prediction,
                'top_features': risk_assessment.contributing_factors[:5],
                'batch_id': f'manual_{timezone.now().strftime("%Y%m%d_%H%M%S")}',
            }
        )
        
        # Risk level emoji
        emoji = {
            'LOW': '🟢',
            'MEDIUM': '🟡',
            'HIGH': '🟠',
            'CRITICAL': '🔴',
        }.get(risk_assessment.risk_level.value, '⚪')
        
        self.stdout.write(
            f'  {emoji} {session.session_id[:20]:20} | '
            f'{prediction:7} | '
            f'anomaly={anomaly_score:.3f} | '
            f'risk={risk_assessment.risk_score:.3f} | '
            f'{risk_assessment.risk_level.value}'
        )
        
        # Generate alert if needed
        alert_created = False
        if risk_assessment.risk_score >= options['threshold']:
            # Use Alert.objects.filter instead of session.alerts (which doesn't exist)
            existing_alert = Alert.objects.filter(
                session=session,
                status__in=['NEW', 'ACKNOWLEDGED', 'INVESTIGATING']
            ).first()
            
            if not existing_alert:
                alert = alert_manager.create_alert(
                    detection_result=detection_result,
                    risk_assessment=risk_assessment,
                    session=session
                )
                if alert:
                    alert_created = True
                    self.stdout.write(self.style.WARNING(
                        f'⚠ Alert created: {alert.alert_id} [{alert.severity}]'
                    ))
        
        return {
            'prediction': prediction,
            'risk_score': risk_assessment.risk_score,
            'alert_created': alert_created,
        }
    
    def _show_alert_summary(self):
        """Show summary of generated alerts"""
        from apps.detection.models import Alert
        
        self.stdout.write('\nAlerts Summary:')
        
        for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            alerts = Alert.objects.filter(severity=severity, status='NEW')
            if alerts.exists():
                self.stdout.write(f'\n  [{severity}] {alerts.count()} alert(s):')
                for alert in alerts[:3]:
                    self.stdout.write(f'    • {alert.alert_id}')
                    self.stdout.write(f'      {alert.title[:60]}')
                    self.stdout.write(f'      Risk: {alert.risk_score:.2%}')