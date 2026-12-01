from utils import get_nessus_client

nessus = get_nessus_client()

if __name__ == "__main__":
    nessus.software_update.settings(update='disabled')
    print("Success")
