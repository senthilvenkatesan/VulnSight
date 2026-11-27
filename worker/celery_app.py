import os
from celery import Celery
from dotenv import load_dotenv
load_dotenv()

celery = Celery("vulnsight", broker=os.getenv("REDIS_URL","redis://localhost:6379/0"),
                backend=os.getenv("REDIS_URL","redis://localhost:6379/0"))

@celery.task(name="vulnsight.run_assessment")
def run_assessment(assessment_id):
    from backend.pipeline import execute_assessment
    return execute_assessment(assessment_id)
