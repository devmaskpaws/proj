from __future__ import annotations

from typing import Any, Dict, List, Set, Tuple
from dataclasses import dataclass


@dataclass
class TaintSource:
	name: str
	line: int
	type: str  # user_input, file_read, network, etc.


@dataclass
class TaintSink:
	name: str
	line: int
	type: str  # sql_execute, eval, file_write, etc.


@dataclass
class TaintFlow:
	source: TaintSource
	sink: TaintSink
	path: List[int]  # line numbers in the flow
	confidence: float


class TaintAnalyzer:
	"""Advanced taint analysis for tracking data flow."""
	
	def __init__(self):
		self.sources: List[TaintSource] = []
		self.sinks: List[TaintSink] = []
		self.flows: List[TaintFlow] = []
	
	def add_source(self, source: TaintSource) -> None:
		"""Add a taint source."""
		self.sources.append(source)
	
	def add_sink(self, sink: TaintSink) -> None:
		"""Add a taint sink."""
		self.sinks.append(sink)
	
	def analyze_flows(self, ir: Any) -> List[TaintFlow]:
		"""Analyze potential taint flows in the IR."""
		flows = []
		
		# Simple proximity-based analysis
		for source in self.sources:
			for sink in self.sinks:
				# Check if source and sink are in reasonable proximity
				if abs(sink.line - source.line) <= 50:
					# Calculate confidence based on distance and context
					distance = abs(sink.line - source.line)
					confidence = max(0.1, 1.0 - (distance / 100.0))
					
					flow = TaintFlow(
						source=source,
						sink=sink,
						path=[source.line, sink.line],
						confidence=confidence
					)
					flows.append(flow)
		
		return flows
	
	def get_high_risk_flows(self, threshold: float = 0.7) -> List[TaintFlow]:
		"""Get flows with confidence above threshold."""
		return [flow for flow in self.flows if flow.confidence >= threshold]
