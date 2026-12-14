"""
Diagnose scoring issues and fix them
Usage: python manage.py diagnose_and_fix
"""
import numpy as np
from django.core.management.base import BaseCommand
from django.utils import timezone


class Command(BaseCommand):
    help = 'Diagnose scoring issues and fix them'

    def add_arguments(self, parser):
        parser.add_argument(
            '--threshold',
            type=float,
            default=0.3,
            help='Risk threshold for alerts (default: 0.3 for testing)'
        )
        parser.add_argument(
            '--retrain',
            action='store_true',
            help='Retrain model before scoring'
        )
        parser.add_argument(
            '--show-features',
            action='store_true',
            help='Show feature values for each session'
        )

    def handle(self, *args, **options):
        self.stdout.write('\n' + '='*60)
        self.stdout.write('DIAGNOSE AND FIX')
        self.stdout.write('='*60 + '\n')

        # Step 1: Show current state
        self._show_current_state(options)

        # Step 2: Retrain if requested
        if options['retrain']:
            self._retrain_model()

        # Step 3: Fix scoring
        self._fix_scoring(options['threshold'])

        # Step 4: Show results
        self._show_results()

    def _show_current_state(self, options):
        """Show detailed current state"""
        from apps.detection.models import DetectionResult, MLModel
        from apps.analysis.models import Session, SessionFeatures
        from django.db.models import Avg, Max, Min, Count

        self.stdout.write('CURRENT STATE:')
        self.stdout.write('-' * 60)

        # Model info
        model = MLModel.objects.filter(
            is_default=True, status='ACTIVE'
        ).first()

        if model:
            self.stdout.write(f'\nModel: {model.name} v{model.version}')
            self.stdout.write(f'  Type:     {model.model_type}')
            self.stdout.write(
                f'  Trained:  {model.training_samples} samples'
            )
            self.stdout.write(
                f'  Features: {len(model.feature_names)}'
            )
        else:
            self.stdout.write(self.style.ERROR('\nNo active model!'))
            return

        # Real sessions
        real_sessions = Session.objects.exclude(
            session_id__startswith='synthetic_'
        ).exclude(metadata__is_external=True)

        self.stdout.write(f'\nReal Sessions: {real_sessions.count()}')

        # Detection results for real sessions
        results = DetectionResult.objects.filter(
            session__in=real_sessions
        )

        self.stdout.write(f'Detection Results: {results.count()}')

        if results.exists():
            stats = results.aggregate(
                avg_anomaly=Avg('anomaly_score'),
                max_anomaly=Max('anomaly_score'),
                min_anomaly=Min('anomaly_score'),
                avg_risk=Avg('risk_score'),
                max_risk=Max('risk_score'),
                min_risk=Min('risk_score'),
            )

            self.stdout.write(f'\nScore Distribution:')
            self.stdout.write(
                f'  Anomaly: '
                f'min={stats["min_anomaly"]:.4f} '
                f'avg={stats["avg_anomaly"]:.4f} '
                f'max={stats["max_anomaly"]:.4f}'
            )
            self.stdout.write(
                f'  Risk:    '
                f'min={stats["min_risk"]:.4f} '
                f'avg={stats["avg_risk"]:.4f} '
                f'max={stats["max_risk"]:.4f}'
            )

            self.stdout.write(f'\nPer-Session Details:')
            self.stdout.write(
                f'{"Session":25} {"Pred":10} '
                f'{"Anomaly":10} {"Risk":10} {"Connections":5}'
            )
            self.stdout.write('-' * 65)

            for r in results.select_related('session'):
                session = r.session
                conn_count = session.connection_count or 0
                self.stdout.write(
                    f'{session.session_id[:24]:25} '
                    f'{r.prediction:10} '
                    f'{r.anomaly_score:.4f}     '
                    f'{r.risk_score:.4f}     '
                    f'{conn_count}'
                )

            # Show features if requested
            if options.get('show_features'):
                self._show_session_features(real_sessions)

        # Identify the problem
        self.stdout.write('\n' + '='*60)
        self.stdout.write('DIAGNOSIS:')
        self.stdout.write('='*60)

        if not results.exists():
            self.stdout.write(self.style.ERROR(
                '✗ No detection results! Pipeline not running.'
            ))
        else:
            max_risk = results.aggregate(max=Max('risk_score'))['max'] or 0
            if max_risk < 0.3:
                self.stdout.write(self.style.WARNING(
                    f'⚠ All risk scores very low (max={max_risk:.4f})'
                    '\n  Cause: Model trained on data that looks similar to your traffic'
                    '\n  Fix: Lower threshold or retrain with more diverse data'
                ))
            elif max_risk < 0.7:
                self.stdout.write(self.style.WARNING(
                    f'⚠ Risk scores below alert threshold (max={max_risk:.4f}, threshold=0.7)'
                    '\n  Fix: Lower threshold with --threshold 0.3'
                ))
            else:
                self.stdout.write(self.style.SUCCESS(
                    f'✓ Scores look good (max={max_risk:.4f})'
                    '\n  Check alert_manager threshold settings'
                ))

    def _show_session_features(self, sessions):
        """Show feature values for sessions"""
        from apps.analysis.models import SessionFeatures

        self.stdout.write('\nSession Features:')
        self.stdout.write('-' * 60)

        for session in sessions[:5]:
            try:
                features = session.features
                self.stdout.write(f'\n{session.session_id[:30]}:')
                self.stdout.write(
                    f'  duration={features.duration_seconds:.1f}s'
                )
                self.stdout.write(
                    f'  bytes_up={features.total_bytes * features.upload_download_ratio:.0f}'
                )
                self.stdout.write(
                    f'  bytes_down={features.total_bytes * (1-features.upload_download_ratio):.0f}'
                )
                self.stdout.write(
                    f'  packets={features.total_packets}'
                )
                self.stdout.write(
                    f'  unique_ports={features.unique_dest_ports}'
                )
                self.stdout.write(
                    f'  success_ratio={features.success_ratio:.3f}'
                )
                self.stdout.write(
                    f'  connection_rate={features.connection_rate:.3f}'
                )
                self.stdout.write(
                    f'  upload_ratio={features.upload_download_ratio:.3f}'
                )
            except Exception as e:
                self.stdout.write(f'  Error: {e}')

    def _retrain_model(self):
        """Retrain model with current data"""
        self.stdout.write('\n' + '='*60)
        self.stdout.write('RETRAINING MODEL')
        self.stdout.write('='*60)

        from apps.analysis.models import SessionFeatures
        from apps.analysis.ml_engine import AnomalyDetector
        from apps.detection.models import MLModel
        from pathlib import Path
        import os
        from django.conf import settings

        # Get all features
        features_qs = SessionFeatures.objects.filter(
            feature_vector__isnull=False
        )

        count = features_qs.count()
        self.stdout.write(f'Training samples: {count}')

        if count < 5:
            self.stdout.write(self.style.WARNING(
                'Too few samples, adding synthetic data first...'
            ))
            from django.core.management import call_command
            call_command(
                'train_model',
                generate_synthetic=True,
                force=True,
                run_inference=False,
                verbosity=0
            )
            return

        # Build matrix
        X = np.array([f.feature_vector for f in features_qs])
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        feature_names = list(features_qs.first().feature_names or [])

        # Show data distribution
        real_features = features_qs.exclude(
            session__session_id__startswith='synthetic_'
        ).exclude(session__metadata__is_external=True)

        synthetic_features = features_qs.filter(
            session__session_id__startswith='synthetic_'
        )

        self.stdout.write(f'  Real samples:      {real_features.count()}')
        self.stdout.write(f'  Synthetic samples: {synthetic_features.count()}')

        # Train with appropriate contamination
        # If we have mostly normal data, use low contamination
        contamination = 0.1

        self.stdout.write(f'  Contamination: {contamination}')
        self.stdout.write('  Training...')

        version = timezone.now().strftime('v%Y%m%d_%H%M%S')

        # Deactivate old models
        MLModel.objects.filter(is_default=True).update(is_default=False)

        model_record = MLModel.objects.create(
            name='WiFi Anomaly Detector',
            version=version,
            model_type='ISOLATION_FOREST',
            description=f'Retrained on {count} samples',
            status='TRAINING',
            is_default=True,
            hyperparameters={
                'n_estimators': 100,
                'contamination': contamination,
                'max_samples': 'auto',
                'random_state': 42,
            }
        )

        try:
            detector = AnomalyDetector(model_type='isolation_forest')
            detector.initialize_model(
                n_estimators=100,
                contamination=contamination,
                max_samples='auto',
                random_state=42,
                n_jobs=-1,
            )

            metrics = detector.fit(X, feature_names=feature_names)

            # Save to MEDIA_ROOT
            media_model_dir = os.path.join(settings.MEDIA_ROOT, 'ml_models')
            os.makedirs(media_model_dir, exist_ok=True)

            model_filename = f'isolation_forest_{version}.pkl'
            model_full_path = os.path.join(media_model_dir, model_filename)

            detector.save_model(model_full_path)

            model_record.model_file = f'ml_models/{model_filename}'
            model_record.training_samples = metrics['training_samples']
            model_record.feature_names = feature_names
            model_record.status = 'ACTIVE'
            model_record.training_completed_at = timezone.now()
            model_record.save()

            self.stdout.write(self.style.SUCCESS(
                f'✓ Model retrained: {metrics["training_samples"]} samples, '
                f'{metrics["training_time_seconds"]:.2f}s'
            ))

        except Exception as e:
            self.stdout.write(self.style.ERROR(f'✗ Training failed: {e}'))
            model_record.status = 'FAILED'
            model_record.save()

    def _fix_scoring(self, threshold: float):
        """Re-score all real sessions with the given threshold"""
        from apps.analysis.models import Session, SessionFeatures
        from apps.analysis.ml_engine import AnomalyDetector
        from apps.analysis.risk_scorer import RiskScorer
        from apps.detection.models import MLModel, DetectionResult
        from apps.detection.alert_manager import AlertManager
        from django.conf import settings
        import os

        self.stdout.write('\n' + '='*60)
        self.stdout.write(f'RESCORING (threshold={threshold})')
        self.stdout.write('='*60)

        # Get active model
        model_record = MLModel.objects.filter(
            is_default=True, status='ACTIVE'
        ).first()

        if not model_record:
            self.stdout.write(self.style.ERROR('No active model!'))
            return

        # Find model file
        model_path = None
        try:
            model_path = model_record.model_file.path
            if not os.path.exists(model_path):
                model_path = None
        except Exception:
            pass

        if not model_path:
            # Search for it
            filename = os.path.basename(model_record.model_file.name)
            for search_dir in [
                os.path.join(settings.MEDIA_ROOT, 'ml_models'),
                os.path.join(settings.BASE_DIR, 'ml_models', 'trained'),
            ]:
                candidate = os.path.join(search_dir, filename)
                if os.path.exists(candidate):
                    model_path = candidate
                    break

        if not model_path:
            self.stdout.write(self.style.ERROR('Model file not found!'))
            return

        # Load model
        detector = AnomalyDetector()
        detector.load_model(model_path)

        risk_scorer = RiskScorer()
        alert_manager = AlertManager()
        alert_manager.alert_threshold = threshold

        # Get real sessions
        real_sessions = Session.objects.exclude(
            session_id__startswith='synthetic_'
        ).exclude(
            metadata__is_external=True
        ).filter(features__isnull=False)

        total = real_sessions.count()
        self.stdout.write(f'\nScoring {total} real sessions...\n')

        scored = 0
        alerts_created = 0
        errors = 0

        self.stdout.write(
            f'{"Session":25} {"Pred":10} '
            f'{"Anomaly":10} {"Risk":10} '
            f'{"Level":10} {"Alert":5}'
        )
        self.stdout.write('-' * 75)

        for session in real_sessions:
            try:
                features = session.features

                if not features or not features.feature_vector:
                    continue

                X = np.array([features.feature_vector])
                X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

                predictions, _ = detector.predict(X)
                anomaly_proba = detector.predict_proba(X)

                anomaly_score = float(anomaly_proba[0])
                prediction = 'anomaly' if predictions[0] == -1 else 'normal'

                features_dict = {
                    'duration_seconds': features.duration_seconds or 0,
                    'time_of_day': features.time_of_day or 0,
                    'total_bytes': features.total_bytes or 0,
                    'total_packets': features.total_packets or 0,
                    'bytes_per_second': features.bytes_per_second or 0,
                    'packets_per_second': features.packets_per_second or 0,
                    'upload_download_ratio': features.upload_download_ratio or 0,
                    'packets_upload_ratio': features.packets_upload_ratio or 0,
                    'unique_dest_ips': features.unique_dest_ips or 0,
                    'unique_dest_ports': features.unique_dest_ports or 0,
                    'successful_connections': features.successful_connections or 0,
                    'failed_connections': features.failed_connections or 0,
                    'success_ratio': features.success_ratio or 0,
                    'connection_rate': features.connection_rate or 0,
                    'ssh_count': features.ssh_count or 0,
                    'avg_packet_size': features.avg_packet_size or 0,
                }

                risk_assessment = risk_scorer.calculate_risk_score(
                    anomaly_score=anomaly_score,
                    features=features_dict
                )

                # Update session
                session.risk_score = risk_assessment.risk_score
                session.label = (
                    'anomaly' if prediction == 'anomaly' else 'normal'
                )
                session.save(update_fields=['risk_score', 'label', 'updated_at'])

                # Update detection result
                detection_result, _ = DetectionResult.objects.update_or_create(
                    session=session,
                    model=model_record,
                    defaults={
                        'anomaly_score': anomaly_score,
                        'risk_score': risk_assessment.risk_score,
                        'confidence': risk_assessment.confidence,
                        'prediction': prediction,
                        'top_features': risk_assessment.contributing_factors[:5],
                        'batch_id': f'fix_{timezone.now().strftime("%Y%m%d_%H%M%S")}',
                    }
                )

                # Generate alert
                alert_created_flag = ''
                if risk_assessment.risk_score >= threshold:
                    existing = session.alerts.filter(
                        status__in=['NEW', 'ACKNOWLEDGED', 'INVESTIGATING']
                    ).exists()

                    if not existing:
                        alert = alert_manager.create_alert(
                            detection_result=detection_result,
                            risk_assessment=risk_assessment,
                            session=session
                        )
                        if alert:
                            alerts_created += 1
                            alert_created_flag = '⚠ YES'

                level_color = {
                    'LOW': '🟢',
                    'MEDIUM': '🟡',
                    'HIGH': '🟠',
                    'CRITICAL': '🔴',
                }.get(risk_assessment.risk_level.value, '⚪')

                self.stdout.write(
                    f'{session.session_id[:24]:25} '
                    f'{prediction:10} '
                    f'{anomaly_score:.4f}     '
                    f'{risk_assessment.risk_score:.4f}     '
                    f'{level_color} {risk_assessment.risk_level.value:8} '
                    f'{alert_created_flag}'
                )

                scored += 1

            except Exception as e:
                self.stdout.write(
                    self.style.ERROR(f'Error: {session.session_id}: {e}')
                )
                errors += 1

        self.stdout.write('\n' + '-' * 75)
        self.stdout.write(f'Scored:        {scored}')
        self.stdout.write(f'Alerts created: {alerts_created}')
        self.stdout.write(f'Errors:        {errors}')

    def _show_results(self):
        """Show final results"""
        from apps.detection.models import Alert, DetectionResult

        self.stdout.write('\n' + '='*60)
        self.stdout.write('FINAL RESULTS')
        self.stdout.write('='*60)

        results = DetectionResult.objects.filter(
            session__session_id__startswith='sess_'
        )
        alerts = Alert.objects.all()

        self.stdout.write(f'\nDetection Results: {results.count()}')
        self.stdout.write(
            f'  Anomalies: {results.filter(prediction="anomaly").count()}'
        )
        self.stdout.write(
            f'  Normal:    {results.filter(prediction="normal").count()}'
        )

        self.stdout.write(f'\nAlerts: {alerts.count()}')
        for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            count = alerts.filter(severity=severity).count()
            if count:
                emoji = {
                    'CRITICAL': '🔴',
                    'HIGH': '🟠',
                    'MEDIUM': '🟡',
                    'LOW': '🟢'
                }[severity]
                self.stdout.write(f'  {emoji} {severity}: {count}')

        if alerts.exists():
            self.stdout.write('\nRecent Alerts:')
            for alert in alerts.order_by('-created_at')[:5]:
                self.stdout.write(
                    f'  [{alert.severity}] {alert.title[:50]}'
                )
                self.stdout.write(
                    f'    Risk: {alert.risk_score:.2%} | '
                    f'Status: {alert.status}'
                )

        self.stdout.write('\nAPI Endpoints to check:')
        self.stdout.write(
            '  GET /api/v1/dashboard/report/?period=1min'
        )
        self.stdout.write(
            '  GET /api/v1/dashboard/live-alerts/?period=1hour'
        )
        self.stdout.write(
            '  GET /api/v1/dashboard/live-sessions/?period=1hour'
        )
        self.stdout.write(
            '  GET /api/v1/alerts/'
        )