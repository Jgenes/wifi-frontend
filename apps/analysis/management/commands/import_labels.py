# apps/analysis/management/commands/import_labels.py
import csv
from datetime import timezone
from django.core.management.base import BaseCommand
from apps.analysis.models import Session

class Command(BaseCommand):
    help = 'Import labels for sessions from CSV file'

    def add_arguments(self, parser):
        parser.add_argument('--file', required=True, help='CSV file with columns: session_id, label, label_source, confidence')

    def handle(self, *args, **options):
        with open(options['file']) as f:
            reader = csv.DictReader(f)
            for row in reader:
                try:
                    session = Session.objects.get(session_id=row['session_id'])
                    session.label = row['label']
                    session.label_source = row.get('label_source', 'manual')
                    session.label_confidence = float(row.get('confidence', 1.0))
                    session.labeled_at = timezone.now()
                    session.save()
                    self.stdout.write(f"Updated {session.session_id}")
                except Exception as e:
                    self.stderr.write(f"Error: {e}")