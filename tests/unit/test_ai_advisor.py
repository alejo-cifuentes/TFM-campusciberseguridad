import unittest
from tfm_scanner.core.models.scan import ScanResult
from tfm_scanner.core.models.host import Host
from tfm_scanner.core.models.port import Port
from tfm_scanner.adapters.output.ai_pentest_advisor import AIPentestAdvisor

class TestAIPentestAdvisor(unittest.TestCase):
    def test_ai_pentest_advisor_roadmap_generation_without_mocks(self):
        """Prueba de comportamiento real sin mocks sobre AIPentestAdvisor."""
        advisor = AIPentestAdvisor()
        scan_result = ScanResult(target_range="172.20.0.10")
        
        host = Host(ip="172.20.0.10", os_family="Linux / Unix (TTL=64)")
        host.open_ports.append(Port(number=21, protocol="TCP", state="open", service="ftp", version="vsftpd 3.0.5"))
        host.open_ports.append(Port(number=80, protocol="TCP", state="open", service="http", version="nginx/1.24.0"))
        host.open_ports.append(Port(number=22, protocol="TCP", state="open", service="ssh", version="OpenSSH 8.9p1"))
        host.open_ports.append(Port(number=445, protocol="TCP", state="open", service="smb"))
        
        scan_result.add_host(host)
        
        # Ejecutar el comportamiento real
        roadmap = advisor.generate_tactical_roadmap(scan_result)
        
        self.assertEqual(roadmap["hosts_analyzed"], 1)
        self.assertEqual(len(roadmap["critical_findings"]), 1)
        self.assertEqual(roadmap["engine_mode"], "Local Heuristic Expert Engine")
        self.assertTrue(len(roadmap["next_steps_commands"]) > 0)
        
        findings = roadmap["critical_findings"][0]
        self.assertEqual(findings["ip"], "172.20.0.10")
        self.assertEqual(findings["os"], "Linux / Unix (TTL=64)")
        
        ports_analyzed = [r["port"] for r in findings["recommendations"]]
        self.assertIn(21, ports_analyzed)
        self.assertIn(80, ports_analyzed)
        self.assertIn(22, ports_analyzed)
        self.assertIn(445, ports_analyzed)
        
        # Validar generación real de comandos
        commands_text = " ".join(roadmap["next_steps_commands"])
        self.assertIn("hydra", commands_text)
        self.assertIn("gobuster", commands_text)
        self.assertIn("ssh-audit", commands_text)
        self.assertIn("crackmapexec", commands_text)

    def test_ai_pentest_advisor_configuration(self):
        """Prueba de configurabilidad con API keys personalizadas."""
        custom_advisor = AIPentestAdvisor(api_key="sk-test-key-12345", provider="openai", model="gpt-4o")
        self.assertEqual(custom_advisor.api_key, "sk-test-key-12345")
        self.assertEqual(custom_advisor.provider, "openai")
        self.assertEqual(custom_advisor.model, "gpt-4o")

        scan_result = ScanResult(target_range="10.0.0.1")
        host = Host(ip="10.0.0.1")
        host.open_ports.append(Port(number=80, protocol="TCP", state="open"))
        scan_result.add_host(host)

        roadmap = custom_advisor.generate_tactical_roadmap(scan_result)
        self.assertEqual(roadmap["engine_mode"], "LLM API Enriched")

    def test_ai_pentest_advisor_empty_or_closed_ports(self):
        advisor = AIPentestAdvisor()
        scan_result = ScanResult(target_range="192.168.1.100")
        host = Host(ip="192.168.1.100", os_family="Windows (TTL=128)")
        host.open_ports.append(Port(number=80, protocol="TCP", state="closed"))
        scan_result.add_host(host)
        
        roadmap = advisor.generate_tactical_roadmap(scan_result)
        self.assertEqual(len(roadmap["critical_findings"][0]["recommendations"]), 0)
        self.assertEqual(len(roadmap["next_steps_commands"]), 0)

if __name__ == "__main__":
    unittest.main()
