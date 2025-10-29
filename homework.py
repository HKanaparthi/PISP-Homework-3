class BLPModel:
    def __init__(self):
        self.lattice = []
        self.subjects = {}
        self.objects = {}
    
    def initLattice(self, levels):
        """Initialize the security lattice"""
        self.lattice = levels
        print(f"Security lattice initialized: {' ⊑ '.join(levels)}\n")
    
    def addSubject(self, pid, max_level, start_level):
        """Add a subject/process with max and starting security levels"""
        self.subjects[pid] = {
            'max_level': max_level,
            'current_level': start_level
        }
        print(f"Subject '{pid}' added - Max Level: {max_level}, Start Level: {start_level}")
    
    def addObject(self, oid, level):
        """Add an object/file with a security level"""
        self.objects[oid] = level
        print(f"Object '{oid}' added - Level: {level}")
    
    def flows_to(self, level1, level2):
        """Check if level1 ⊑ level2 (level1 flows to level2)"""
        idx1 = self.lattice.index(level1)
        idx2 = self.lattice.index(level2)
        return idx1 <= idx2
    
    def setLevel(self, pid, new_level):
        """Change the security level of a subject (only raising allowed)"""
        subject = self.subjects[pid]
        current = subject['current_level']
        max_level = subject['max_level']
        
        print(f"\n--- setLevel Operation ---")
        print(f"{pid} attempts to change level from {current} to {new_level}")
        
        # Check if it's raising (not lowering)
        if not self.flows_to(current, new_level):
            print(f"❌ DENIED: Cannot lower security level from {current} to {new_level}")
            raise Exception("Cannot lower security level")
        
        # Check if new level doesn't exceed max
        if not self.flows_to(new_level, max_level):
            print(f"❌ DENIED: {new_level} exceeds maximum level {max_level}")
            raise Exception("New level exceeds maximum level")
        
        subject['current_level'] = new_level
        print(f"✓ ALLOWED: {pid}'s level successfully changed to {new_level}")
    
    def read(self, pid, oid):
        """Read operation - enforce no read up rule"""
        subject = self.subjects[pid]
        obj_level = self.objects[oid]
        current_level = subject['current_level']
        max_level = subject['max_level']
        
        print(f"\n--- Read Operation ---")
        print(f"{pid} (current: {current_level}, max: {max_level}) attempts to read {oid} (level: {obj_level})")
        
        # Case 1: Object level flows to current level - allow directly
        if self.flows_to(obj_level, current_level):
            print(f"✓ ALLOWED: {obj_level} ⊑ {current_level} (no level change)")
            return True
        
        # Case 2: Object level flows to max level - auto-raise
        elif self.flows_to(obj_level, max_level):
            old_level = current_level
            subject['current_level'] = obj_level
            print(f"✓ ALLOWED: Auto-raised {pid} from {old_level} to {obj_level}")
            return True
        
        # Case 3: Deny - read up violation
        else:
            print(f"❌ DENIED: Read-up violation - {obj_level} does not flow to max_level {max_level}")
            raise Exception("No read up violation")
    
    def write(self, pid, oid):
        """Write operation - enforce no write down rule"""
        subject = self.subjects[pid]
        obj_level = self.objects[oid]
        current_level = subject['current_level']
        
        print(f"\n--- Write Operation ---")
        print(f"{pid} (current: {current_level}) attempts to write to {oid} (level: {obj_level})")
        
        # Check no-write-down rule
        if self.flows_to(current_level, obj_level):
            print(f"✓ ALLOWED: {current_level} ⊑ {obj_level}")
            return True
        else:
            print(f"❌ DENIED: Write-down violation - {current_level} does not flow to {obj_level}")
            raise Exception("No write down violation")


def run_test_case(case_num, description, test_func):
    """Helper function to run each test case independently"""
    print(f"\n{'='*70}")
    print(f"TEST CASE #{case_num}: {description}")
    print(f"{'='*70}")
    
    # Initialize fresh BLP model for each test
    blp = BLPModel()
    blp.initLattice(["U", "C", "S", "TS"])
    
    blp.addSubject("alice", max_level="S", start_level="U")
    blp.addSubject("bob", max_level="C", start_level="C")
    blp.addSubject("eve", max_level="U", start_level="U")
    
    blp.addObject("pub.txt", level="U")
    blp.addObject("emails.txt", level="C")
    blp.addObject("username.txt", level="S")
    blp.addObject("password.txt", level="TS")
    
    print()
    
    # Run the test
    try:
        test_func(blp)
        print(f"\n✓ Test case completed successfully")
    except Exception as e:
        print(f"\n✓ Test case completed with denial: {e}")


# Test Cases
if __name__ == "__main__":
    
    # Case 1
    run_test_case(1, "Alice reads a C file",
                  lambda blp: blp.read("alice", "emails.txt"))
    
    # Case 2
    run_test_case(2, "Alice reads a TS file",
                  lambda blp: blp.read("alice", "password.txt"))
    
    # Case 3
    run_test_case(3, "Eve reads a U file",
                  lambda blp: blp.read("eve", "pub.txt"))
    
    # Case 4
    run_test_case(4, "Eve reads a C file",
                  lambda blp: blp.read("eve", "emails.txt"))
    
    # Case 5
    run_test_case(5, "Bob reads a TS file",
                  lambda blp: blp.read("bob", "password.txt"))
    
    # Case 6
    def case6(blp):
        blp.read("alice", "emails.txt")
        blp.write("alice", "pub.txt")
    run_test_case(6, "Alice reads C, writes U", case6)
    
    # Case 7
    def case7(blp):
        blp.read("alice", "emails.txt")
        blp.write("alice", "password.txt")
    run_test_case(7, "Alice reads C, writes TS", case7)
    
    # Case 8
    def case8(blp):
        blp.read("alice", "emails.txt")
        blp.write("alice", "emails.txt")
        blp.read("alice", "username.txt")
        blp.write("alice", "emails.txt")
    run_test_case(8, "Alice reads C, writes C, reads S, writes C", case8)
    
    # Case 9
    def case9(blp):
        blp.read("alice", "emails.txt")
        blp.write("alice", "username.txt")
        blp.read("alice", "password.txt")
        blp.write("alice", "emails.txt")
    run_test_case(9, "Alice reads C, writes S, reads TS, writes C", case9)
    
    # Case 10
    def case10(blp):
        blp.read("alice", "pub.txt")
        blp.write("alice", "emails.txt")
        blp.read("bob", "emails.txt")
    run_test_case(10, "Alice reads U, writes C, Bob reads C", case10)
    
    # Case 11
    def case11(blp):
        blp.read("alice", "pub.txt")
        blp.write("alice", "username.txt")
        blp.read("bob", "username.txt")
    run_test_case(11, "Alice reads U, writes S, Bob reads S", case11)
    
    # Case 12
    def case12(blp):
        blp.read("alice", "pub.txt")
        blp.write("alice", "password.txt")
        blp.read("bob", "password.txt")
    run_test_case(12, "Alice reads U, writes TS, Bob reads TS", case12)
    
    # Case 13
    def case13(blp):
        blp.read("alice", "pub.txt")
        blp.write("alice", "emails.txt")
        blp.read("eve", "emails.txt")
    run_test_case(13, "Alice reads U, writes C, Eve reads C", case13)
    
    # Case 14
    def case14(blp):
        blp.read("alice", "emails.txt")
        blp.write("alice", "pub.txt")
        blp.read("eve", "pub.txt")
    run_test_case(14, "Alice reads C, writes U, Eve reads U", case14)
    
    # Case 15
    def case15(blp):
        blp.setLevel("alice", "S")
        blp.read("alice", "username.txt")
    run_test_case(15, "Alice sets level to S, reads S", case15)
    
    # Case 16
    def case16(blp):
        blp.read("alice", "emails.txt")
        blp.setLevel("alice", "U")
        blp.write("alice", "pub.txt")
        blp.read("eve", "pub.txt")
    run_test_case(16, "Alice reads C, sets to U, writes U, Eve reads U", case16)
    
    # Case 17
    def case17(blp):
        blp.read("alice", "username.txt")
        blp.setLevel("alice", "C")
        blp.write("alice", "emails.txt")
        blp.read("eve", "emails.txt")
    run_test_case(17, "Alice reads S, sets to C, writes C, Eve reads C", case17)