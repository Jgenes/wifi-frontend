from django.core.management.base import BaseCommand
from apps.core.tasks import cleanup_old_data


class Command(BaseCommand):
    help = 'Manually trigger cleanup of old data'
    
    def add_arguments(self, parser):
        parser.add_argument(
            '--async',
            action='store_true',
            dest='run_async',
            help='Run cleanup as async Celery task',
        )
    
    def handle(self, *args, **options):
        self.stdout.write('Starting data cleanup...')
        
        if options['run_async']:
            cleanup_old_data.delay()
            self.stdout.write(self.style.SUCCESS('Cleanup task queued'))
        else:
            result = cleanup_old_data()
            if result['success']:
                self.stdout.write(self.style.SUCCESS(f'Cleanup completed: {result["stats"]}'))
            else:
                self.stdout.write(self.style.ERROR(f'Cleanup failed: {result["error"]}'))