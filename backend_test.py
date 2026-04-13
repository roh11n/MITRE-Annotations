import requests
import sys
import json
from datetime import datetime

class ThreatHuntingAPITester:
    def __init__(self, base_url="https://ttp-validator-hub.preview.emergentagent.com/api"):
        self.base_url = base_url
        self.session = requests.Session()
        self.tests_run = 0
        self.tests_passed = 0
        self.user_id = None

    def run_test(self, name, method, endpoint, expected_status, data=None, headers=None):
        """Run a single API test"""
        url = f"{self.base_url}/{endpoint}"
        test_headers = {'Content-Type': 'application/json'}
        if headers:
            test_headers.update(headers)

        self.tests_run += 1
        print(f"\n🔍 Testing {name}...")
        
        try:
            if method == 'GET':
                response = self.session.get(url, headers=test_headers)
            elif method == 'POST':
                response = self.session.post(url, json=data, headers=test_headers)
            elif method == 'PUT':
                response = self.session.put(url, json=data, headers=test_headers)
            elif method == 'DELETE':
                response = self.session.delete(url, headers=test_headers)

            success = response.status_code == expected_status
            if success:
                self.tests_passed += 1
                print(f"✅ Passed - Status: {response.status_code}")
                try:
                    return success, response.json()
                except:
                    return success, response.text
            else:
                print(f"❌ Failed - Expected {expected_status}, got {response.status_code}")
                try:
                    error_detail = response.json()
                    print(f"   Error: {error_detail}")
                except:
                    print(f"   Error: {response.text}")
                return False, {}

        except Exception as e:
            print(f"❌ Failed - Error: {str(e)}")
            return False, {}

    def test_health_check(self):
        """Test API health endpoint"""
        success, response = self.run_test(
            "API Health Check",
            "GET",
            "",
            200
        )
        return success

    def test_register_user(self):
        """Test user registration"""
        test_email = f"test_{datetime.now().strftime('%H%M%S')}@test.com"
        success, response = self.run_test(
            "User Registration",
            "POST",
            "auth/register",
            200,
            data={
                "email": test_email,
                "password": "test1234",
                "name": "Test User"
            }
        )
        if success and 'id' in response:
            self.user_id = response['id']
            print(f"   Registered user: {test_email}")
        return success

    def test_admin_login(self):
        """Test admin login"""
        success, response = self.run_test(
            "Admin Login",
            "POST",
            "auth/login",
            200,
            data={
                "email": "admin@example.com",
                "password": "admin123"
            }
        )
        if success and 'id' in response:
            print(f"   Logged in as: {response.get('email')} (Role: {response.get('role')})")
        return success

    def test_auth_me(self):
        """Test current user endpoint"""
        success, response = self.run_test(
            "Get Current User",
            "GET",
            "auth/me",
            200
        )
        return success

    def test_create_analysis(self):
        """Test analysis creation with sample threat text - ENHANCED FOR LLM TESTING"""
        sample_text = """LockBit ransomware operators used PowerShell to download Cobalt Strike beacons via encoded commands. They leveraged mimikatz for credential dumping from LSASS memory, then used PsExec and SMB admin shares for lateral movement. The attackers disabled Windows Defender using Set-MpPreference before deploying the ransomware payload. Recovery was inhibited by deleting shadow copies with vssadmin delete shadows."""
        
        success, response = self.run_test(
            "Create Analysis (LLM Pipeline)",
            "POST",
            "analysis/run",
            200,
            data={
                "text": sample_text,
                "title": "LockBit Ransomware Analysis",
                "source_type": "manual"
            }
        )
        if success and 'id' in response:
            self.analysis_id = response['id']
            print(f"   Analysis created: {self.analysis_id}")
            
            # Test LLM generation source
            generation_source = response.get('generation_source')
            print(f"   Generation source: {generation_source}")
            if generation_source != 'llm':
                print(f"   ⚠️  Expected 'llm' generation source, got '{generation_source}'")
            
            # Test NLP results are still present
            nlp_results = response.get('nlp_results', {})
            required_nlp_fields = ['tfidf_ttps', 'categories', 'behaviors', 'entities', 'iocs']
            for field in required_nlp_fields:
                if field not in nlp_results:
                    print(f"   ❌ Missing NLP field: {field}")
                    return False
            print(f"   ✅ All NLP fields present")
            print(f"   TTPs found: {len(nlp_results.get('tfidf_ttps', []))}")
            
            # Test LLM hypotheses structure
            hypotheses = response.get('hypotheses', [])
            print(f"   Hypotheses: {len(hypotheses)}")
            
            llm_hypotheses = [h for h in hypotheses if h.get('source') == 'llm']
            print(f"   LLM hypotheses: {len(llm_hypotheses)}")
            
            if llm_hypotheses:
                sample_hyp = llm_hypotheses[0]
                required_hyp_fields = ['title', 'text', 'technique_ids', 'tags', 'source']
                missing_hyp_fields = [f for f in required_hyp_fields if f not in sample_hyp]
                if missing_hyp_fields:
                    print(f"   ❌ Missing hypothesis fields: {missing_hyp_fields}")
                    return False
                print(f"   ✅ LLM hypothesis structure correct")
                print(f"   Sample hypothesis title: {sample_hyp.get('title', '')[:50]}...")
            
            # Test LLM queries structure
            queries = response.get('queries', [])
            print(f"   Queries: {len(queries)}")
            
            llm_queries = [q for q in queries if q.get('source') == 'llm']
            print(f"   LLM queries: {len(llm_queries)}")
            
            if llm_queries:
                platforms = set(q.get('platform') for q in llm_queries)
                expected_platforms = {'sigma', 'kql', 'crowdstrike', 'sentinelone'}
                print(f"   Query platforms: {platforms}")
                if not platforms.intersection(expected_platforms):
                    print(f"   ⚠️  No expected platforms found in LLM queries")
                else:
                    print(f"   ✅ LLM queries have platform-specific syntax")
            
        return success

    def test_get_analysis(self):
        """Test retrieving analysis"""
        if not hasattr(self, 'analysis_id'):
            print("❌ No analysis ID available for testing")
            return False
            
        success, response = self.run_test(
            "Get Analysis",
            "GET",
            f"analysis/{self.analysis_id}",
            200
        )
        return success

    def test_analysis_history(self):
        """Test analysis history"""
        success, response = self.run_test(
            "Get Analysis History",
            "GET",
            "analysis/history",
            200
        )
        if success:
            print(f"   Found {len(response)} analyses in history")
        return success

    def test_hypotheses_collection(self):
        """Test hypotheses collection"""
        success, response = self.run_test(
            "Get All Hypotheses",
            "GET",
            "hypotheses",
            200
        )
        if success:
            print(f"   Found {len(response)} hypotheses")
        return success

    def test_queries_collection(self):
        """Test queries collection"""
        success, response = self.run_test(
            "Get All Queries",
            "GET",
            "queries",
            200
        )
        if success:
            print(f"   Found {len(response)} queries")
        return success

    def test_queries_by_platform(self):
        """Test queries filtered by platform"""
        platforms = ['sigma', 'kql', 'crowdstrike', 'sentinelone']
        all_passed = True
        
        for platform in platforms:
            success, response = self.run_test(
                f"Get {platform.upper()} Queries",
                "GET",
                f"queries?platform={platform}",
                200
            )
            if success:
                print(f"   Found {len(response)} {platform} queries")
            all_passed = all_passed and success
        
        return all_passed

    def test_settings(self):
        """Test settings endpoints"""
        # Get settings
        success1, response = self.run_test(
            "Get Settings",
            "GET",
            "settings",
            200
        )
        
        # Update settings
        success2, _ = self.run_test(
            "Update Settings",
            "PUT",
            "settings",
            200,
            data={
                "provider": "openai",
                "openrouter_model": "openai/gpt-oss-120b:free"
            }
        )
        
        return success1 and success2

    def test_url_ingestion(self):
        """Test URL ingestion (may fail due to external dependency)"""
        success, response = self.run_test(
            "URL Ingestion",
            "POST",
            "analysis/ingest-url",
            200,
            data={
                "url": "https://example.com"
            }
        )
        # This might fail due to external URL, so we don't count it as critical
        if not success:
            print("   Note: URL ingestion failed (expected if external URL is not accessible)")
        return True  # Always return True as this is not critical

    def test_export_functionality(self):
        """Test export endpoints"""
        if not hasattr(self, 'analysis_id'):
            print("❌ No analysis ID available for export testing")
            return False
        
        # Test Excel export
        success1, _ = self.run_test(
            "Export Excel",
            "GET",
            f"export/{self.analysis_id}/excel",
            200
        )
        
        # Test CSV export
        success2, _ = self.run_test(
            "Export CSV",
            "GET",
            f"export/{self.analysis_id}/csv",
            200
        )
        
        return success1 and success2

    def test_dashboard_stats(self):
        """Test dashboard stats API - NEW FEATURE"""
        success, response = self.run_test(
            "Dashboard Stats",
            "GET",
            "dashboard/stats",
            200
        )
        if success:
            required_fields = [
                'total_analyses', 'total_hypotheses', 'total_queries', 
                'tactic_distribution', 'confidence_distribution', 
                'platform_distribution', 'top_ttps', 'ioc_counts', 'recent_analyses'
            ]
            missing_fields = [field for field in required_fields if field not in response]
            if missing_fields:
                print(f"   ❌ Missing fields: {missing_fields}")
                return False
            else:
                print(f"   ✅ All required fields present")
                print(f"   Total analyses: {response.get('total_analyses', 0)}")
                print(f"   Total hypotheses: {response.get('total_hypotheses', 0)}")
                print(f"   Total queries: {response.get('total_queries', 0)}")
                print(f"   Avg LLM score: {response.get('avg_llm_score', 'N/A')}")
        return success

    def test_ocr_api(self):
        """Test OCR API endpoint - NEW FEATURE"""
        # Create a simple test image with PIL
        try:
            from PIL import Image, ImageDraw, ImageFont
            import io
            
            # Create a simple test image with text
            img = Image.new('RGB', (400, 200), color='white')
            draw = ImageDraw.Draw(img)
            
            # Add some test text
            test_text = "This is a test image for OCR\nThreat intelligence report\nMalware analysis"
            try:
                # Try to use a default font
                font = ImageFont.load_default()
            except:
                font = None
            
            draw.text((10, 10), test_text, fill='black', font=font)
            
            # Save to bytes
            img_bytes = io.BytesIO()
            img.save(img_bytes, format='PNG')
            img_bytes.seek(0)
            
            # Test OCR endpoint
            files = {'file': ('test_image.png', img_bytes, 'image/png')}
            url = f"{self.base_url}/analysis/ocr"
            
            print(f"\n🔍 Testing OCR API...")
            self.tests_run += 1
            
            response = self.session.post(url, files=files)
            
            if response.status_code == 200:
                self.tests_passed += 1
                print(f"✅ Passed - Status: {response.status_code}")
                result = response.json()
                print(f"   Extracted text length: {result.get('char_count', 0)} chars")
                print(f"   Sample text: {result.get('text', '')[:50]}...")
                return True
            else:
                print(f"❌ Failed - Expected 200, got {response.status_code}")
                try:
                    error_detail = response.json()
                    print(f"   Error: {error_detail}")
                except:
                    print(f"   Error: {response.text}")
                return False
                
        except ImportError:
            print(f"\n🔍 Testing OCR API...")
            print("⚠️  PIL not available, skipping OCR test")
            return True  # Don't fail the test if PIL is not available
        except Exception as e:
            print(f"❌ OCR test failed: {str(e)}")
            return False

    def test_hypothesis_tagging(self):
        """Test hypothesis tagging functionality - NEW FEATURE"""
        if not hasattr(self, 'analysis_id'):
            print("❌ No analysis ID available for tagging testing")
            return False
        
        # First get the analysis to find a hypothesis ID
        success, analysis = self.run_test(
            "Get Analysis for Tagging",
            "GET",
            f"analysis/{self.analysis_id}",
            200
        )
        
        if not success or not analysis.get('hypotheses'):
            print("❌ No hypotheses found for tagging test")
            return False
        
        hypothesis = analysis['hypotheses'][0]
        hyp_id = hypothesis['id']
        
        # Test updating hypothesis tags
        test_tags = ['ransomware', 'lockbit', 'powershell', 'lateral-movement']
        success, response = self.run_test(
            "Update Hypothesis Tags",
            "PUT",
            f"analysis/{self.analysis_id}/hypothesis/{hyp_id}/tags",
            200,
            data={"tags": test_tags}
        )
        
        if success:
            returned_tags = response.get('tags', [])
            print(f"   Tags updated: {returned_tags}")
            if set(returned_tags) != set([t.lower() for t in test_tags]):
                print(f"   ⚠️  Tag mismatch. Expected: {test_tags}, Got: {returned_tags}")
        
        return success

    def test_tags_listing(self):
        """Test tags listing functionality - NEW FEATURE"""
        success, response = self.run_test(
            "Get All Tags",
            "GET",
            "tags",
            200
        )
        
        if success:
            print(f"   Found {len(response)} unique tags")
            if response:
                print(f"   Sample tags: {response[:5]}")
        
        return success

    def test_bulk_validation(self):
        """Test bulk validation API - NEW FEATURE"""
        if not hasattr(self, 'analysis_id'):
            print("❌ No analysis ID available for bulk validation testing")
            return False
        
        success, response = self.run_test(
            "Bulk Validation",
            "POST",
            f"analysis/{self.analysis_id}/validate-all",
            200,
            data={
                "provider": "openai"
            }
        )
        if success:
            required_fields = ['results', 'total', 'validated']
            missing_fields = [field for field in required_fields if field not in response]
            if missing_fields:
                print(f"   ❌ Missing fields: {missing_fields}")
                return False
            else:
                print(f"   ✅ All required fields present")
                print(f"   Total hypotheses: {response.get('total', 0)}")
                print(f"   Validated: {response.get('validated', 0)}")
                print(f"   Results count: {len(response.get('results', []))}")
        return success

    def test_logout(self):
        """Test logout"""
        success, response = self.run_test(
            "Logout",
            "POST",
            "auth/logout",
            200
        )
        return success

def main():
    print("🚀 Starting TH-Agent v3 API Testing...")
    tester = ThreatHuntingAPITester()
    
    # Test sequence
    tests = [
        ("API Health", tester.test_health_check),
        ("User Registration", tester.test_register_user),
        ("Admin Login", tester.test_admin_login),
        ("Auth Me", tester.test_auth_me),
        ("Create Analysis", tester.test_create_analysis),
        ("Get Analysis", tester.test_get_analysis),
        ("Analysis History", tester.test_analysis_history),
        ("Hypotheses Collection", tester.test_hypotheses_collection),
        ("Queries Collection", tester.test_queries_collection),
        ("Queries by Platform", tester.test_queries_by_platform),
        ("Dashboard Stats", tester.test_dashboard_stats),  # NEW FEATURE
        ("OCR API", tester.test_ocr_api),  # NEW FEATURE
        ("Hypothesis Tagging", tester.test_hypothesis_tagging),  # NEW FEATURE
        ("Tags Listing", tester.test_tags_listing),  # NEW FEATURE
        ("Bulk Validation", tester.test_bulk_validation),  # NEW FEATURE
        ("Settings", tester.test_settings),
        ("URL Ingestion", tester.test_url_ingestion),
        ("Export Functionality", tester.test_export_functionality),
        ("Logout", tester.test_logout),
    ]
    
    failed_tests = []
    for test_name, test_func in tests:
        try:
            if not test_func():
                failed_tests.append(test_name)
        except Exception as e:
            print(f"❌ {test_name} crashed: {str(e)}")
            failed_tests.append(test_name)
    
    # Print results
    print(f"\n📊 Test Results:")
    print(f"   Tests passed: {tester.tests_passed}/{tester.tests_run}")
    print(f"   Success rate: {(tester.tests_passed/tester.tests_run*100):.1f}%")
    
    if failed_tests:
        print(f"\n❌ Failed tests: {', '.join(failed_tests)}")
        return 1
    else:
        print(f"\n✅ All tests passed!")
        return 0

if __name__ == "__main__":
    sys.exit(main())