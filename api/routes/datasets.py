"""Read-only dataset metadata and packet retrieval."""
from typing import Annotated
from fastapi import APIRouter, Path, Query, Request

from api.errors import ServiceError
from api import analytics
from api.schemas import APIErrorResponse, DatasetMetadata, PacketDetail, PacketPage
from api.schemas import AlertDetail, AlertList, DatasetStatistics, ProtocolDistribution, TrafficSeries

router = APIRouter(tags=["datasets"], responses={
    404: {"model": APIErrorResponse}, 422: {"model": APIErrorResponse}, 503: {"model": APIErrorResponse},
})


def repository(request: Request):
    repo = getattr(request.app.state, "datasets", None)
    if repo is None:
        raise ServiceError(503, "DATASET_SERVICE_UNAVAILABLE", "Dataset repository has not started.")
    return repo


@router.get("/datasets/{dataset_id}", response_model=DatasetMetadata)
def metadata(dataset_id: str, request: Request):
    return repository(request).metadata(dataset_id)


@router.get("/datasets/{dataset_id}/packets", response_model=PacketPage)
def packets(dataset_id: str, request: Request,
            offset: Annotated[int, Query(ge=0)] = 0,
            limit: Annotated[int, Query(ge=1, le=100)] = 50):
    return repository(request).packets(dataset_id, offset, limit)


@router.get("/datasets/{dataset_id}/packets/{packet_no}", response_model=PacketDetail)
def packet(dataset_id: str, packet_no: Annotated[int, Path(ge=1)], request: Request):
    return repository(request).packet(dataset_id, packet_no)


@router.get("/datasets/{dataset_id}/statistics", response_model=DatasetStatistics)
def statistics(dataset_id: str, request: Request):
    return analytics.statistics(dataset_id, repository(request).records(dataset_id))


@router.get("/datasets/{dataset_id}/protocols", response_model=ProtocolDistribution)
def protocols(dataset_id: str, request: Request):
    return analytics.protocols(dataset_id, repository(request).records(dataset_id))


@router.get("/datasets/{dataset_id}/traffic", response_model=TrafficSeries)
def traffic(dataset_id: str, request: Request,
            bucket_seconds: Annotated[int, Query(ge=1, le=3600)] = 1):
    return analytics.traffic(dataset_id, repository(request).records(dataset_id), bucket_seconds)


@router.get("/datasets/{dataset_id}/alerts", response_model=AlertList,
            responses={500: {"model": APIErrorResponse}})
def alerts(dataset_id: str, request: Request):
    return analytics.alerts(dataset_id, repository(request).records(dataset_id))


@router.get("/datasets/{dataset_id}/alerts/{alert_id}", response_model=AlertDetail,
            responses={500: {"model": APIErrorResponse}})
def alert(dataset_id: str, alert_id: str, request: Request):
    return analytics.alert_detail(dataset_id, repository(request).records(dataset_id), alert_id)
