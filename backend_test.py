import requests
import sys
import json
import time
from datetime import datetime

class TTPValidatorTester:
    def __init__(self, base_url="https://ttp-validator-hub.preview.emergentagent.com"):
        self.base_url = base_url
        self.token = None
        self.tests_run = 0
        self.tests_passed = 0
        self.session = requests.Session()
        self.session.headers.update({'Content-Type': 'application/json'})

    def run_test(self, name, method, endpoint, expected_status, data=None, timeout=30):
        """Run a single API test"""
        url = f"{self.base_url}/api/{endpoint}"
        headers = {'Content-Type': 'application/json'}
        if self.token:
            headers['Authorization'] = f'Bearer {self.token}'

        self.tests_run += 1
        print(f"\n🔍 Testing {name}...")
        
        try:
            if method == 'GET':
                response = self.session.get(url, headers=headers, timeout=timeout)
            elif method == 'POST':
                response = self.session.post(url, json=data, headers=headers, timeout=timeout)
            elif method == 'PUT':
                response = self.session.put(url, json=data, headers=headers, timeout=timeout)
            elif method == 'DELETE':
                response = self.session.delete(url, headers=headers, timeout=timeout)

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
                    error_data = response.json()
                    print(f"   Error: {error_data}")
                except:
                    print(f"   Error: {response.text}")
                return False, {}

        except requests.exceptions.Timeout:
            print(f"❌ Failed - Request timed out after {timeout}s")
            return False, {}
        except Exception as e:
            print(f"❌ Failed - Error: {str(e)}")
            return False, {}

    def test_login(self, email, password):
        """Test login and get token"""
        success, response = self.run_test(
            "Admin Login",
            "POST",
            "auth/login",
            200,
            data={"email": email, "password": password}
        )
        if success and isinstance(response, dict):
            # Extract token from cookies or response
            print(f"   Login successful for: {response.get('email', 'unknown')}")
            return True
        return False

    def test_url_ingestion(self):
        """Test URL ingestion with Warlock ransomware URL"""
        test_url = "https://www.trendmicro.com/en_us/research/25/h/warlock-ransomware.html"
        success, response = self.run_test(
            "URL Ingestion - Warlock Ransomware",
            "POST",
            "analysis/ingest-url",
            200,
            data={"url": test_url},
            timeout=60
        )
        
        if success and isinstance(response, dict):
            title = response.get('title', '')
            text = response.get('text', '')
            url = response.get('url', '')
            
            print(f"   Title: {title[:100]}...")
            print(f"   Text length: {len(text)} characters")
            print(f"   URL: {url}")
            
            # Verify we got meaningful content
            if len(text) > 500 and 'warlock' in text.lower():
                print("   ✅ Content extraction successful")
                return True, response
            else:
                print("   ❌ Content extraction insufficient")
                return False, response
        
        return False, {}

    def test_analysis_pipeline(self):
        """Test analysis pipeline with Warlock sample text"""
        sample_text = """Warlock ransomware exploits unpatched Microsoft SharePoint CVE-2024-38094 to gain initial access. PowerShell encoded commands download Cobalt Strike beacons. Mimikatz for LSASS credential dumping. Lateral movement via PsExec and SMB. Windows Defender disabled with Set-MpPreference. Shadow copies deleted with vssadmin delete shadows."""
        
        success, response = self.run_test(
            "Analysis Pipeline - Warlock Sample",
            "POST",
            "analysis/run",
            200,
            data={
                "text": sample_text,
                "title": "Warlock Ransomware Analysis Test",
                "source_type": "manual"
            },
            timeout=90  # LLM analysis takes 15-30 seconds, allow extra time
        )
        
        if success and isinstance(response, dict):
            # Check for generation_model field
            gen_model = response.get('generation_model', '')
            gen_source = response.get('generation_source', '')
            hypotheses = response.get('hypotheses', [])
            queries = response.get('queries', [])
            
            print(f"   Generation Model: {gen_model}")
            print(f"   Generation Source: {gen_source}")
            print(f"   Hypotheses Count: {len(hypotheses)}")
            print(f"   Queries Count: {len(queries)}")
            
            # Verify Claude or GPT-4o model was used
            model_check = 'claude' in gen_model.lower() or 'gpt-4o' in gen_model.lower()
            if model_check:
                print(f"   ✅ Correct model used: {gen_model}")
            else:
                print(f"   ❌ Unexpected model: {gen_model}")
            
            # Check hypotheses have LLM source and proper structure
            llm_hyps = [h for h in hypotheses if h.get('source') == 'llm']
            print(f"   LLM Hypotheses: {len(llm_hyps)}")
            
            if llm_hyps:
                sample_hyp = llm_hyps[0]
                has_title = bool(sample_hyp.get('title'))
                has_tags = bool(sample_hyp.get('tags'))
                print(f"   Sample hypothesis has title: {has_title}")
                print(f"   Sample hypothesis has tags: {has_tags}")
            
            # Check query quality - platform-specific syntax
            platforms = ['sigma', 'kql', 'crowdstrike', 'sentinelone']
            platform_queries = {p: [q for q in queries if q.get('platform') == p] for p in platforms}
            
            for platform, pqueries in platform_queries.items():
                print(f"   {platform.upper()} queries: {len(pqueries)}")
                if pqueries:
                    sample_query = pqueries[0]['query']
                    # Basic syntax checks
                    if platform == 'sigma' and 'detection:' in sample_query:
                        print(f"   ✅ {platform} has proper YAML structure")
                    elif platform == 'kql' and 'DeviceProcessEvents' in sample_query:
                        print(f"   ✅ {platform} has proper KQL syntax")
                    elif platform == 'crowdstrike' and '#event_simpleName=' in sample_query:
                        print(f"   ✅ {platform} has proper LogScale syntax")
                    elif platform == 'sentinelone' and 'EventType' in sample_query:
                        print(f"   ✅ {platform} has proper Power Query syntax")
                    else:
                        print(f"   ⚠️ {platform} query syntax unclear")
            
            return model_check and len(llm_hyps) > 0, response
        
        return False, {}

    def test_dashboard_stats(self):
        """Test dashboard stats endpoint"""
        success, response = self.run_test(
            "Dashboard Stats",
            "GET",
            "dashboard/stats",
            200
        )
        
        if success and isinstance(response, dict):
            stats = ['total_analyses', 'total_hypotheses', 'total_queries', 'total_ttps']
            for stat in stats:
                value = response.get(stat, 0)
                print(f"   {stat}: {value}")
            return True, response
        
        return False, {}

    def test_hypothesis_collection(self):
        """Test hypothesis collection endpoint"""
        success, response = self.run_test(
            "Hypothesis Collection",
            "GET",
            "hypotheses",
            200
        )
        
        if success and isinstance(response, list):
            print(f"   Total hypotheses collected: {len(response)}")
            if response:
                sample = response[0]
                has_analysis_id = bool(sample.get('analysis_id'))
                has_tags = bool(sample.get('tags'))
                print(f"   Sample has analysis_id: {has_analysis_id}")
                print(f"   Sample has tags: {has_tags}")
            return True, response
        
        return False, {}

def main():
    # Setup
    tester = TTPValidatorTester()
    
    print("🚀 Starting TTP Validator Hub Backend Tests")
    print(f"Backend URL: {tester.base_url}")
    
    # Test 1: Login
    if not tester.test_login("admin@example.com", "admin123"):
        print("❌ Login failed, stopping tests")
        return 1
    
    # Test 2: URL Ingestion
    url_success, url_data = tester.test_url_ingestion()
    if not url_success:
        print("⚠️ URL ingestion failed, but continuing with other tests")
    
    # Test 3: Analysis Pipeline (most important test)
    analysis_success, analysis_data = tester.test_analysis_pipeline()
    if not analysis_success:
        print("❌ Analysis pipeline failed - this is critical")
    
    # Test 4: Dashboard Stats
    dashboard_success, dashboard_data = tester.test_dashboard_stats()
    
    # Test 5: Hypothesis Collection
    hyp_success, hyp_data = tester.test_hypothesis_collection()
    
    # Print final results
    print(f"\n📊 Final Results:")
    print(f"Tests passed: {tester.tests_passed}/{tester.tests_run}")
    print(f"Success rate: {(tester.tests_passed/tester.tests_run)*100:.1f}%")
    
    # Critical test evaluation
    critical_passed = analysis_success
    if critical_passed:
        print("✅ Critical analysis pipeline working")
        return 0
    else:
        print("❌ Critical analysis pipeline failed")
        return 1

if __name__ == "__main__":
    sys.exit(main())