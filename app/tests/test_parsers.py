"""Tests for code parsers."""
import pytest
import os
from sast_yaml_rules.core.parsers import python_parser, js_parser, java_parser, go_parser


def test_python_parser_basic():
	"""Test basic Python parser functionality."""
	# Create a test Python file
	test_code = """
def dangerous_function():
	user_input = input("Enter data: ")
	eval(user_input)
	return 42
"""
	
	import tempfile
	with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
		f.write(test_code)
		tmp_path = f.name
	
	try:
		ir = python_parser.parse_file(tmp_path)
		assert ir.language == "python"
		assert len(ir.functions) > 0
		assert "dangerous_function" in ir.functions
		assert ir.indicators.get("has_eval") == True
	finally:
		os.unlink(tmp_path)


def test_js_parser_basic():
	"""Test basic JavaScript parser functionality."""
	test_code = """
function handleRequest(req, res) {
	const userData = req.query.id;
	document.write(userData);
	eval(req.body.code);
}
"""
	
	import tempfile
	with tempfile.NamedTemporaryFile(mode='w', suffix='.js', delete=False) as f:
		f.write(test_code)
		tmp_path = f.name
	
	try:
		ir = js_parser.parse_file(tmp_path)
		assert ir.language == "javascript"
		assert len(ir.calls) > 0
		assert ir.indicators.get("has_eval") == True
	finally:
		os.unlink(tmp_path)


def test_java_parser_basic():
	"""Test basic Java parser functionality."""
	test_code = """
import java.sql.*;

public class TestClass {
	public void executeQuery(String query) {
		Connection conn = DriverManager.getConnection("jdbc:mysql://localhost/test");
		Statement stmt = conn.createStatement();
		stmt.executeQuery(query);
	}
}
"""
	
	import tempfile
	with tempfile.NamedTemporaryFile(mode='w', suffix='.java', delete=False) as f:
		f.write(test_code)
		tmp_path = f.name
	
	try:
		ir = java_parser.parse_file(tmp_path)
		assert ir.language == "java"
		assert len(ir.imports) > 0
		assert any("java.sql" in i for i in ir.imports)
		assert ir.indicators.get("has_sql_execute") == True
	finally:
		os.unlink(tmp_path)


def test_go_parser_basic():
	"""Test basic Go parser functionality."""
	test_code = """
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	query := os.Args[1]
	db.Query(query)
}
"""
	
	import tempfile
	with tempfile.NamedTemporaryFile(mode='w', suffix='.go', delete=False) as f:
		f.write(test_code)
		tmp_path = f.name
	
	try:
		ir = go_parser.parse_file(tmp_path)
		assert ir.language == "go"
		assert len(ir.imports) > 0
		assert "database/sql" in ir.imports
		assert ir.indicators.get("has_sql_execute") == True
	finally:
		os.unlink(tmp_path)
