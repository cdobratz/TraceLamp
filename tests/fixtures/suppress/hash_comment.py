subprocess.run(["ls"])  # tracelamp:ignore tracelamp/shell-execution
# tracelamp:ignore tracelamp/shell-execution, tracelamp/not-a-real-rule
os.system("ls")
