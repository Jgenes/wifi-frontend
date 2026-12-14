"""
Management command to extract features from real sessions
(sessions that have actual ConnectionRecord data)

Usage: python manage.py extract_features
       python manage.py extract_features --all
       python manage.py extract_features --status
"""
import logging
from django.core.management.base import BaseCommand
from django.db.models import Count

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = 'Extract ML features from real sessions with connection data'
    
    def add_arguments(self, parser):
        parser.add_argument(
            '--all',
            action='store_true',
            help='Re-extract features for all real sessions (not synthetic/external)'
        )
        parser.add_argument(
            '--status',
            action='store_true',
            help='Show current status without processing'
        )
        parser.add_argument(
            '--force',
            action='store_true',
            help='Force re-extract even if features exist'
        )
    
    def handle(self, *args, **options):
        from apps.analysis.models import Session, SessionFeatures
        from apps.analysis.feature_extractor import FeatureExtractor
        
        self.stdout.write('\n' + '='*60)
        self.stdout.write('Feature Extraction')
        self.stdout.write('='*60 + '\n')
        
        # Show status
        self._show_status()
        
        if options['status']:
            return
        
        # Get REAL sessions only (sessions with actual connections)
        # Exclude synthetic and external sessions
        real_sessions = self._get_real_sessions(options)
        
        total = real_sessions.count()
        
        if total == 0:
            self.stdout.write(self.style.WARNING(
                '\nNo real sessions to process!'
            ))
            self.stdout.write(
                'Real sessions are created from uploaded conn.log files.'
            )
            self.stdout.write(
                'Upload a conn.log file to create real sessions.'
            )
            
            # Check if there are synthetic sessions that need scoring
            synthetic_with_features = SessionFeatures.objects.filter(
                session__metadata__is_external=True
            ).count()
            
            if synthetic_with_features > 0:
                self.stdout.write(self.style.SUCCESS(
                    f'\n✓ Found {synthetic_with_features} external/synthetic '
                    f'sessions with features ready for ML training.'
                ))
                self.stdout.write(
                    'Run: python manage.py train_model --generate-synthetic'
                )
            return
        
        self.stdout.write(f'Processing {total} real sessions...\n')
        
        extractor = FeatureExtractor()
        created = 0
        updated = 0
        skipped = 0
        errors = 0
        
        for session in real_sessions:
            try:
                connections = session.connections.all()
                conn_count = connections.count()
                
                if conn_count == 0:
                    self.stdout.write(
                        f'  ⚠ Skipping {session.session_id[:20]} - no connections'
                    )
                    skipped += 1
                    continue
                
                # Check if features already exist
                existing_features = SessionFeatures.objects.filter(session=session).first()
                
                if existing_features and not options['force'] and not options['all']:
                    skipped += 1
                    continue
                
                # Extract features
                features = extractor.extract_session_features(session, connections)
                
                if existing_features and (options['force'] or options['all']):
                    # Update existing features
                    for field in [
                        'duration_seconds', 'time_of_day', 'day_of_week',
                        'is_weekend', 'is_business_hours',
                        'total_bytes', 'total_packets', 'bytes_per_second',
                        'packets_per_second', 'upload_download_ratio',
                        'packets_upload_ratio', 'unique_dest_ips',
                        'unique_dest_ports', 'unique_protocols', 'unique_services',
                        'tcp_count', 'udp_count', 'icmp_count', 'other_proto_count',
                        'tcp_ratio', 'udp_ratio', 'http_count', 'https_count',
                        'dns_count', 'ssh_count', 'other_service_count',
                        'successful_connections', 'failed_connections',
                        'rejected_connections', 'success_ratio',
                        'avg_packet_size', 'std_packet_size',
                        'avg_connection_duration', 'std_connection_duration',
                        'connection_rate', 'uses_well_known_ports',
                        'uses_high_ports', 'port_diversity_score',
                        'feature_vector', 'feature_names', 'extractor_version',
                    ]:
                        if hasattr(features, field):
                            setattr(existing_features, field, getattr(features, field))
                    
                    existing_features.save()
                    updated += 1
                    self.stdout.write(f'  ↻ Updated: {session.session_id[:20]} ({conn_count} connections)')
                else:
                    features.save()
                    created += 1
                    self.stdout.write(f'  ✓ Created: {session.session_id[:20]} ({conn_count} connections)')
                
            except Exception as e:
                self.stdout.write(
                    self.style.ERROR(f'  ✗ Error: {session.session_id[:20]}: {e}')
                )
                logger.exception(f'Feature extraction error: {e}')
                errors += 1
        
        # Summary
        self.stdout.write('\n' + '-'*60)
        self.stdout.write(f'Created:  {created}')
        self.stdout.write(f'Updated:  {updated}')
        self.stdout.write(f'Skipped:  {skipped}')
        self.stdout.write(f'Errors:   {errors}')
        self.stdout.write(self.style.SUCCESS('\nDone!'))
        
        # Show next steps
        total_features = SessionFeatures.objects.count()
        self.stdout.write(f'\nTotal features available: {total_features}')
        
        if total_features >= 5:
            self.stdout.write(self.style.SUCCESS(
                '\nNext steps:'
            ))
            self.stdout.write('  1. Train model: python manage.py train_model --generate-synthetic --run-inference')
            self.stdout.write('  2. Score sessions: python manage.py score_sessions')
            self.stdout.write('  3. Check alerts: python manage.py check_alerts')
        else:
            self.stdout.write(self.style.WARNING(
                f'\nOnly {total_features} features available.'
                ' Upload more conn.log files or use --generate-synthetic'
            ))
    
    def _show_status(self):
        """Show current feature extraction status"""
        from apps.analysis.models import Session, SessionFeatures
        
        total_sessions = Session.objects.count()
        
        # Real sessions (from actual conn.log files)
        real_sessions = Session.objects.exclude(
            metadata__is_external=True
        ).exclude(
            session_id__startswith='synthetic_'
        )
        
        real_with_connections = sum(
            1 for s in real_sessions
            if s.connections.exists()
        )
        
        real_with_features = SessionFeatures.objects.filter(
            session__in=real_sessions
        ).count()
        
        # External/synthetic sessions
        external_sessions = Session.objects.filter(
            metadata__is_external=True
        ).count()
        
        synthetic_sessions = Session.objects.filter(
            session_id__startswith='synthetic_'
        ).count()
        
        external_with_features = SessionFeatures.objects.filter(
            session__metadata__is_external=True
        ).count()
        
        self.stdout.write('Current Status:')
        self.stdout.write(f'  Total Sessions:          {total_sessions}')
        self.stdout.write(f'  Real Sessions:           {real_sessions.count()}')
        self.stdout.write(f'    With connections:      {real_with_connections}')
        self.stdout.write(f'    With features:         {real_with_features}')
        self.stdout.write(f'  External Sessions:       {external_sessions}')
        self.stdout.write(f'    With features:         {external_with_features}')
        self.stdout.write(f'  Synthetic Sessions:      {synthetic_sessions}')
        self.stdout.write(f'  Total Features:          {SessionFeatures.objects.count()}')
        self.stdout.write('')
    
    def _get_real_sessions(self, options):
        """Get sessions that have real connection data"""
        from apps.analysis.models import Session, SessionFeatures
        
        # Exclude synthetic and external sessions
        sessions = Session.objects.exclude(
            metadata__is_external=True
        ).exclude(
            session_id__startswith='synthetic_'
        ).exclude(
            session_id__startswith='ext_'
        )
        
        if not options['all'] and not options['force']:
            # Only sessions without features
            sessions = sessions.filter(features__isnull=True)
        
        return sessions