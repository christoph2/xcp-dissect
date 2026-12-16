"""
xcp_dissect — XCP protocol frame dissector.

Import the C++ extension and re-export its public symbols.
Scapy packet definitions are exported optionally (require scapy>=2.5).
"""

from ._xcp_dissect import Direction, Dissector, TransportLayer

__all__ = ["Direction", "Dissector", "TransportLayer"]
__version__ = "0.1.0"

# Optional Scapy layer — only available when scapy is installed.
HAS_SCAPY = False
try:
    from .scapy_xcp import (  # noqa: F401
        XCPTransport,
        XCPCommand,
        XCPPositiveResponse,
        XCPNegativeResponse,
        XCPEvent,
        XCPServiceRequest,
        XCPConnectResponse,
        XCPGetStatusResponse,
        # Commands
        XCPConnect,
        XCPDisconnect,
        XCPGetStatus,
        XCPSynch,
        XCPGetCommModeInfo,
        XCPGetId,
        XCPSetRequest,
        XCPGetSeed,
        XCPUnlock,
        XCPSetMTA,
        XCPUpload,
        XCPShortUpload,
        XCPBuildChecksum,
        XCPTransportLayerCmd,
        # CAN transport layer sub-commands
        XCPGetSlaveIdCan,
        XCPGetSlaveIdCanEchoResponse,
        XCPGetSlaveIdCanInverseResponse,
        XCPGetDaqId,
        XCPGetDaqIdResponse,
        XCPSetDaqId,
        # ETH transport layer sub-commands
        XCPGetSlaveIdEth,
        XCPGetSlaveIdEthResponse,
        XCPGetSlaveIdExtended,
        XCPGetSlaveIdExtendedResponse,
        XCPSetSlaveIpAddress,
        XCPSetSlaveIpAddressResponse,
        XCPSetSlaveIpAddressNegResponse,
        XCPUserCmd,
        XCPDownload,
        XCPDownloadNext,
        XCPDownloadMax,
        XCPShortDownload,
        XCPModifyBits,
        XCPSetCalPage,
        XCPGetCalPage,
        XCPGetPagProcessorInfo,
        XCPGetSegmentInfo,
        XCPGetPageInfo,
        XCPSetSegmentMode,
        XCPGetSegmentMode,
        XCPCopyCalPage,
        XCPClearDaqList,
        XCPSetDaqPtr,
        XCPWriteDaq,
        XCPSetDaqListMode,
        XCPGetDaqListMode,
        XCPStartStopDaqList,
        XCPStartStopSynch,
        XCPGetDaqClock,
        XCPReadDaq,
        XCPGetDaqProcessorInfo,
        XCPGetDaqResolutionInfo,
        XCPGetDaqListInfo,
        XCPGetDaqEventInfo,
        XCPFreeDaq,
        XCPAllocDaq,
        XCPAllocOdt,
        XCPAllocOdtEntry,
        XCPProgramStart,
        XCPProgramClear,
        XCPProgram,
        XCPProgramReset,
        XCPGetPgmProcessorInfo,
        XCPGetSectorInfo,
        XCPProgramPrepare,
        XCPProgramFormat,
        XCPProgramNext,
        XCPProgramMax,
        XCPProgramVerify,
        XCPWriteDaqMultiple,
        XCPTimeCorrelationProperties,
        XCPDtoCtrProperties,
        XCPLevel1Cmd,
        XCPGetVersion,
        XCPSetDaqPackedMode,
        XCPGetDaqPackedMode,
        # Constants
        XCP_ERROR_CODES,
        XCP_EVENT_CODES,
        XCP_UDP_PORT,
    )
    HAS_SCAPY = True
except ImportError:
    pass
